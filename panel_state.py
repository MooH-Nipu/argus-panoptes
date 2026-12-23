"""State sesi panel, validasi input, dan guard autentikasi lokal."""

from __future__ import annotations

import ipaddress
import secrets
import threading
import time
from collections import deque
from datetime import datetime
from functools import wraps
from typing import Any, Optional
from urllib.parse import urlparse

from flask import redirect, request, session, url_for

import config_store as cfg
from alarm_rules import _norm

MAX_LOG_LINES = 500
MIN_POLL_INTERVAL = 30
MAX_POLL_INTERVAL = 86_400
MAX_CLOSE_LIMIT = 500
MAX_ACTION_DELAY = 300
SESSION_IDLE_TTL = 8 * 60 * 60
LOGIN_WINDOW = 60
LOGIN_LIMIT = 5


class BotState:
    """State satu bot per sesi analyst. Thread + log buffer + kontrol stop."""

    def __init__(self) -> None:
        self.thread: Optional[threading.Thread] = None
        self.stop_event = threading.Event()
        self.lock = threading.Lock()
        self.logs: deque[str] = deque(maxlen=MAX_LOG_LINES)
        self.running = False
        self.base_url = ""
        self.username = ""
        self.upstream_cookie = ""
        self.last_activity = time.time()
        self.last_cycle: str = ""
        # Epoch (detik) kapan siklus berikutnya mulai. 0 = lagi nggak cooldown
        # (bot lagi kerja / belum jalan). Dipakai UI buat hitung mundur.
        self.next_cycle_at: float = 0.0
        self.fast_poll_clients: tuple[str, ...] = ()
        self.fast_poll_active = False
        self.stats = {"closed": 0, "skipped": 0, "left": 0, "cycles": 0}

    def log(self, msg: str) -> None:
        # Jam platform (WIB) biar sama dengan badge shift UI, nggak UTC di container.
        stamp = datetime.now(cfg.UPSTREAM_TZ).strftime("%H:%M:%S")
        with self.lock:
            self.logs.append(f"[{stamp}] {msg}")

    def snapshot(self) -> dict[str, Any]:
        with self.lock:
            # Sisa detik cooldown sampai siklus berikutnya (0 kalau lagi kerja
            # atau nggak jalan). Server yang ngitung biar nggak beda jam browser.
            cooldown = (
                max(0, int(self.next_cycle_at - time.time()))
                if self.next_cycle_at
                else 0
            )
            return {
                "running": self.running,
                "logs": list(self.logs),
                "stats": dict(self.stats),
                "last_cycle": self.last_cycle,
                "username": self.username,
                "base_url": self.base_url,
                "cooldown": cooldown,
                "fast_poll_clients": list(self.fast_poll_clients)
                if self.running
                else [],
                "fast_poll_active": self.fast_poll_active,
            }


# Bot per session id. Lokal jadi praktis 1 user, tapi tetap keyed by session.
RUNNING_BOTS: dict[str, BotState] = {}
_BOTS_LOCK = threading.Lock()
_LOGIN_ATTEMPTS: dict[tuple[str, str], deque[float]] = {}
_LOGIN_LOCK = threading.Lock()


def _get_sid() -> str:
    if "sid" not in session:
        session["sid"] = secrets.token_hex(16)
    return session["sid"]


def _get_bot(create: bool = False) -> Optional[BotState]:
    sid = _get_sid()
    with _BOTS_LOCK:
        bot = RUNNING_BOTS.get(sid)
        if (
            bot
            and not bot.running
            and time.time() - bot.last_activity > SESSION_IDLE_TTL
        ):
            bot.upstream_cookie = ""
            RUNNING_BOTS.pop(sid, None)
            bot = None
        if bot is None and create:
            bot = BotState()
            RUNNING_BOTS[sid] = bot
        if bot:
            bot.last_activity = time.time()
        return bot


def _login_allowed(username: str) -> bool:
    key = (request.remote_addr or "unknown", username.casefold())
    now = time.time()
    with _LOGIN_LOCK:
        attempts = _LOGIN_ATTEMPTS.setdefault(key, deque())
        while attempts and now - attempts[0] >= LOGIN_WINDOW:
            attempts.popleft()
        if len(attempts) >= LOGIN_LIMIT:
            return False
        attempts.append(now)
        return True


def _csrf_token() -> str:
    token = session.get("csrf_token")
    if not token:
        token = secrets.token_urlsafe(32)
        session["csrf_token"] = token
    return token


PRIVATE_UPSTREAM_NETWORKS = tuple(
    ipaddress.ip_network(value)
    for value in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "fc00::/7")
)


def _is_private_upstream_address(value: str) -> bool:
    address = ipaddress.ip_address(value)
    return any(address in network for network in PRIVATE_UPSTREAM_NETWORKS)


def validate_base_url(value: str) -> str:
    parsed = urlparse(value.strip())
    if parsed.scheme != "https" or not parsed.hostname:
        raise ValueError("Base URL must be HTTPS with a valid host.")
    if parsed.username or parsed.password or parsed.query or parsed.fragment:
        raise ValueError("Base URL must not contain credentials, query, or fragment.")
    if parsed.path not in ("", "/"):
        raise ValueError("Base URL must not contain a path.")
    try:
        port = 443 if parsed.port is None else parsed.port
    except ValueError as exc:
        raise ValueError("Invalid Base URL port.") from exc
    if port < 1:
        raise ValueError("Invalid Base URL port.")
    try:
        address = ipaddress.ip_address(parsed.hostname)
    except ValueError as exc:
        raise ValueError(
            "Platform base URL must be a private IP literal, not a hostname."
        ) from exc
    if not _is_private_upstream_address(str(address)):
        raise ValueError("Platform base URL must point to a safe private network.")
    display_host = (
        f"[{address.compressed}]" if address.version == 6 else address.compressed
    )
    return f"https://{display_host}" + (f":{port}" if port != 443 else "")


def _clean_fast_poll_clients(value: Any) -> list[str]:
    if not isinstance(value, str) or len(value) > 8000:
        raise ValueError("Fast-poll clients must be text, at most 8000 characters.")
    if any(not char.isprintable() and char not in "\r\n" for char in value):
        raise ValueError("Fast-poll client names must not contain control characters.")
    clients = {}
    for line in value.splitlines():
        name = line.strip()
        if len(name) > 120:
            raise ValueError("Fast-poll client names must be at most 120 characters.")
        if name:
            clients.setdefault(_norm(name), name)
    if len(clients) > 50:
        raise ValueError("Fast-poll clients must contain at most 50 unique names.")
    return list(clients.values())


def validate_start_settings(form: Any, defaults: dict[str, Any]) -> dict[str, Any]:
    interval = _to_int(form.get("poll_interval_seconds"), -1)
    if not MIN_POLL_INTERVAL <= interval <= MAX_POLL_INTERVAL:
        raise ValueError(
            f"Interval must be {MIN_POLL_INTERVAL}-{MAX_POLL_INTERVAL} seconds."
        )
    max_close = _to_int(form.get("max_close_per_cycle"), -1)
    if not 1 <= max_close <= MAX_CLOSE_LIMIT:
        raise ValueError(f"Max close must be 1-{MAX_CLOSE_LIMIT}.")
    delay_min = _to_int(
        form.get("action_delay_min_seconds"), defaults["action_delay_min_seconds"]
    )
    delay_max = _to_int(
        form.get("action_delay_max_seconds"), defaults["action_delay_max_seconds"]
    )
    if not 0 <= delay_min <= delay_max <= MAX_ACTION_DELAY:
        raise ValueError(
            f"Action delay must be 0-{MAX_ACTION_DELAY} seconds with min <= max."
        )
    return {
        **defaults,
        "poll_interval_seconds": interval,
        "fast_poll_clients": _clean_fast_poll_clients(
            form.get("fast_poll_clients", "")
        ),
        "max_close_per_cycle": max_close,
        "action_delay_min_seconds": delay_min,
        "action_delay_max_seconds": delay_max,
        "protect_high_severity": form.get("protect_high_severity") == "on",
        "dry_run": form.get("live_mode") != "on",
        "enable_suppress_fallback": form.get("enable_suppress_fallback") == "on",
    }


def login_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        bot = _get_bot()
        if not bot or not bot.upstream_cookie:
            return redirect(url_for("login"))
        return view(*args, **kwargs)

    return wrapped


def _to_int(val: Any, default: int) -> int:
    try:
        return int(val)
    except (TypeError, ValueError):
        return default


# Milestone hanya untuk tampilan; tidak mengubah kebijakan mutasi.
ACHIEVEMENTS = (
    (
        0,
        "Fresh Intern Energy",
        "Still believes every alarm is a real attack. Adorable.",
    ),
    (
        1_000,
        "Alarm Janitor",
        "A thousand alarms swept. Nobody said thanks. Nobody ever will.",
    ),
    (
        5_000,
        "Professional Noise Ignorer",
        "Can tell a real 'critical' from an agent having a bad day.",
    ),
    (
        10_000,
        "False Positive Whisperer",
        "Alarms go quiet when you walk by. They know.",
    ),
    (
        20_000,
        "SIEM Sweeper Supreme",
        "The Undefined tab is empty more often than your fridge at month's end.",
    ),
    (
        50_000,
        "Ticket Queue Exorcist",
        "You banish alarm queues like demons. Vendor rules fear you now.",
    ),
    (
        100_000,
        "Lord of the Undefined Tab",
        "A hundred thousand verdicts. You're not an analyst anymore. You're SOC lore.",
    ),
)


def achievement_progress(count: int) -> dict[str, Any]:
    reached = [a for a in ACHIEVEMENTS if count >= a[0]]
    upcoming = [a for a in ACHIEVEMENTS if count < a[0]]
    floor, title, description = reached[-1]
    nxt = upcoming[0] if upcoming else None
    pct = 100 if nxt is None else int((count - floor) * 100 / (nxt[0] - floor))
    return {
        "count": count,
        "title": title,
        "description": description,
        "unlocked": [name for need, name, _ in reached if need > 0],
        "next_title": nxt[1] if nxt else "",
        "next_at": nxt[0] if nxt else 0,
        "percent": pct,
        "ladder": [
            {"at": need, "title": name, "description": desc, "unlocked": count >= need}
            for need, name, desc in ACHIEVEMENTS
        ],
    }
