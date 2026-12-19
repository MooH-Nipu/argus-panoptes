"""Flask control panel Argus Panoptes.

Model pemakaian (PROJECT_SPEC §5): lokal per-PC, on-demand. Analyst buka
http://localhost:5000 -> login (username+password akun platform) -> pilih shift
& interval -> Start -> bot jalan di background thread, sapu tiap interval,
live log muncul di dashboard -> Stop kapan aja.

Whitelist & protect list di-CRUD lewat halaman Rules. Setting (interval,
shift, toggle protect-severity) diatur dari dashboard.

CATATAN KEAMANAN: app ini didesain buat localhost. Password platform cuma
dipegang di memory selama bot jalan (buat login sekali di awal), nggak
disimpan ke disk. Jangan expose ke network tanpa HTTPS + auth tambahan.
"""

from __future__ import annotations

import secrets
import threading
import time
from datetime import datetime
from typing import Any

import httpx
from flask import (
    Flask,
    jsonify,
    redirect,
    render_template,
    request,
    session,
    url_for,
)

import action_hash
import argus_core as core
import config_store as cfg
from alarm_cycle import _run_one_cycle as _run_one_cycle
from panel_state import (
    _BOTS_LOCK,
    _csrf_token,
    _get_bot,
    _get_sid,
    _login_allowed,
    login_required,
    validate_base_url,
    validate_start_settings,
)
from panel_state import _LOGIN_ATTEMPTS as _LOGIN_ATTEMPTS
from panel_state import RUNNING_BOTS as RUNNING_BOTS
from panel_state import SESSION_IDLE_TTL as SESSION_IDLE_TTL
from panel_state import BotState as BotState
from rule_routes import register_rules

app = Flask(__name__)
app.secret_key = secrets.token_hex(32)  # sesi Flask lokal, regenerate tiap start
app.config.update(
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Strict",
    MAX_CONTENT_LENGTH=16 * 1024,
)


# Judul login, dirotasi random tiap render (filter Jinja `random`).
LOGIN_TAGLINES = (
    "SOC: SERING OVERTIME CUY",
    "BOT YANG KERJA, ANALIS YANG NGOPI",
    "FALSE POSITIVE ADALAH JALAN NINJAKU",
    "CLOSE ALARM, OPEN KOPI",
)

app.jinja_env.globals.update(
    login_taglines=LOGIN_TAGLINES,
    csrf_token=_csrf_token,
    whitelist_rule_version=cfg.whitelist_rule_version,
)


@app.before_request
def verify_csrf():
    if request.method != "POST":
        return None
    supplied = request.form.get("csrf_token") or request.headers.get("X-CSRF-Token", "")
    expected = session.get("csrf_token", "")
    if not expected or not secrets.compare_digest(supplied, expected):
        return jsonify(
            {"ok": False, "error": "Invalid CSRF token. Refresh the page."}
        ), 403
    return None


@app.after_request
def add_security_headers(response):
    response.headers["Cache-Control"] = "no-store"
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["Content-Security-Policy"] = (
        "default-src 'self'; style-src 'self' 'unsafe-inline'; "
        "script-src 'self' 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'"
    )
    if request.is_secure:
        response.headers["Strict-Transport-Security"] = "max-age=31536000"
    return response


# Browser hanya menyimpan sid acak. Cookie platform tinggal di BotState server-side.


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "GET":
        # Kalau udah login, langsung ke dashboard.
        bot = _get_bot()
        if bot and bot.upstream_cookie:
            return redirect(url_for("index"))
        return render_template("login.html")

    base_url = (request.form.get("base_url") or "").strip()
    username = (request.form.get("username") or "").strip()
    password = request.form.get("password") or ""
    if not base_url or not username or not password:
        return render_template(
            "login.html", error="Base URL, username, and password are required."
        )
    if not _login_allowed(username):
        return render_template(
            "login.html", error="Too many login attempts. Try again in a minute."
        ), 429

    try:
        base_url = validate_base_url(base_url)
        cookie = core.login(base_url, username, password)
    except (ValueError, core.LoginError, core.ArgusError, httpx.HTTPError) as exc:
        return render_template(
            "login.html",
            error=f"Login failed: {exc}",
            base_url=base_url,
            username=username,
        )

    bot = _get_bot(create=True)
    if bot is None:
        raise RuntimeError("Failed to create local session state.")
    bot.upstream_cookie = cookie
    bot.base_url = base_url.rstrip("/")
    bot.username = username
    session["base_url"] = base_url
    session["username"] = username
    return redirect(url_for("index"))


@app.route("/logout", methods=["POST"])
@login_required
def logout():
    # Stop bot dulu kalau lagi jalan (cookie-nya bakal ilang).
    bot = _get_bot()
    if bot and bot.running:
        bot.stop_event.set()
    if bot:
        if bot.thread and bot.thread.is_alive():
            bot.thread.join(timeout=2)
        bot.upstream_cookie = ""
        with _BOTS_LOCK:
            RUNNING_BOTS.pop(_get_sid(), None)
    session.clear()
    return redirect(url_for("login"))


def _run_window(bot, cookie, window, settings, *, budget=None):
    shift, date_from, date_to = window
    bot.log(f"Cycle start. Shift {shift}, dates {date_from} to {date_to}.")
    options = dict(max_close=budget, date_from=date_from, date_to=date_to, last_days="")
    try:
        return _run_one_cycle(bot, cookie, shift, settings, **options)
    except core.ArgusTransientError as exc:
        bot.log(f"Cycle SKIPPED (platform busy): {exc}")
        return 0
    except core.ArgusStaleAction as exc:
        bot.log(f"Stale Next-Action hash: {exc}")
        action_hash.refresh(bot.base_url, cookie, log=bot.log)
        try:
            return _run_one_cycle(bot, cookie, shift, settings, **options)
        except core.ArgusError as retry_exc:
            bot.log(f"Cycle ERROR after hash refresh: {retry_exc}")
            return 0


def _sweep_windows(bot, cookie, settings):
    # Shift aktif memakai budget dulu; grace hanya mengambil sisanya.
    budget = int(settings["max_close_per_cycle"])
    for window in reversed(cfg.shift_windows()):
        if budget <= 0 or bot.stop_event.is_set():
            break
        budget -= _run_window(bot, cookie, window, settings, budget=budget)


def _wait_next_cycle(bot, cycle_start, interval):
    elapsed = time.time() - cycle_start
    remaining = max(0, interval - int(elapsed))
    if remaining:
        bot.log(f"Cycle done. Next cycle in {remaining}s.")
        with bot.lock:
            bot.next_cycle_at = time.time() + remaining
    bot.stop_event.wait(remaining)
    with bot.lock:
        bot.next_cycle_at = 0.0


def _bot_loop(bot: BotState, cookie: str, settings: dict[str, Any]) -> None:
    """Loop utama: sapu tiap interval sampai stop_event di-set (§8).
    Window shift dihitung dari jam platform tiap awal siklus (cfg.shift_windows)."""

    interval = int(settings["poll_interval_seconds"])
    protect_high = bool(settings["protect_high_severity"])
    max_close = int(settings["max_close_per_cycle"])
    action_delay = (
        int(settings["action_delay_min_seconds"]),
        int(settings["action_delay_max_seconds"]),
    )

    limit_txt = "unlimited" if max_close <= 0 else f"max {max_close}/sweep"
    bot.log(
        f"Bot started. Auto shift (platform clock WIB, 1h grace), interval={interval}s, "
        f"protect_high_severity={'ON' if protect_high else 'OFF'}, "
        f"close {limit_txt}, random action delay={action_delay[0]}-{action_delay[1]}s."
    )

    # Ambil hash server action yang berlaku sekarang, biar redeploy nggak bikin bot
    # berhenti dengan 400. Dua tahap: fetch dulu (ada di /x-alarm), lalu detail
    # (take/close cuma di /x-alarm/<group_id>, dan butuh hash fetch yang baru).
    action_hash.refresh(bot.base_url, cookie, log=bot.log)
    try:
        first = core.fetch_all_open_alarms(
            bot.base_url,
            cookie,
            cfg.shift_windows()[0][0],
            page_size=1,
        )
        if first and (gid := first[0].get("group_id")):
            action_hash.refresh(bot.base_url, cookie, group_id=gid, log=bot.log)
    except core.ArgusError as exc:
        bot.log(f"Hash discovery: detail page skipped ({exc}).")

    try:
        while not bot.stop_event.is_set():
            cycle_start = time.time()
            _sweep_windows(bot, cookie, settings)
            with bot.lock:
                bot.stats["cycles"] += 1
                bot.last_cycle = datetime.now(cfg.UPSTREAM_TZ).strftime(
                    "%Y-%m-%d %H:%M:%S"
                )

            _wait_next_cycle(bot, cycle_start, interval)
    except core.ArgusAuthError as exc:
        bot.log(f"AUTH ERROR: {exc} Please log in again.")
    except core.ArgusError as exc:
        bot.log(f"Cycle ERROR: {exc}")
    except Exception as exc:  # noqa: BLE001 - worker must fail closed and reset state
        bot.log(f"Unexpected ERROR: {exc}")
    finally:
        bot.log("Bot stopped.")
        with bot.lock:
            bot.running = False
            bot.next_cycle_at = 0.0


# Milestone achievement (jumlah alarm verified). Display doang.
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


@app.route("/health")
def health():
    return jsonify({"ok": True})


@app.route("/favicon.ico")
def favicon():
    # Browser selalu minta favicon; 204 biar console nggak 404.
    return "", 204


@app.route("/")
@login_required
def index():
    bot = _get_bot()
    settings = cfg.load_settings()
    return render_template(
        "index.html",
        running=bot.running if bot else False,
        shift_windows=cfg.shift_windows(),
        settings=settings,
        username=session.get("username", ""),
        base_url=session.get("base_url", ""),
    )


@app.route("/start", methods=["POST"])
@login_required
def start():
    bot = _get_bot(create=True)
    if bot is None:
        raise RuntimeError("Failed to create local session state.")
    cookie = bot.upstream_cookie
    base_url = bot.base_url
    if not cookie or not base_url:
        return jsonify(
            {"ok": False, "error": "Login session expired. Please log in again."}
        ), 401

    try:
        settings = validate_start_settings(request.form, cfg.load_settings())
    except ValueError as exc:
        return jsonify({"ok": False, "error": str(exc)}), 400
    with bot.lock:
        if bot.running:
            return jsonify({"ok": False, "error": "Bot is already running."}), 400
        cfg.save_settings(settings)
        bot.stop_event.clear()
        bot.running = True
        bot.logs.clear()
        bot.stats = {"closed": 0, "skipped": 0, "left": 0, "cycles": 0}
        thread = threading.Thread(
            target=_bot_loop, args=(bot, cookie, settings), daemon=True
        )
        bot.thread = thread
    thread.start()
    return jsonify({"ok": True, "dry_run": settings["dry_run"]})


@app.route("/stop", methods=["POST"])
@login_required
def stop():
    bot = _get_bot()
    if not bot or not bot.running:
        return jsonify({"ok": False, "error": "Bot is not running."}), 400
    bot.stop_event.set()
    bot.log("Stop requested, waiting for cycle to halt...")
    return jsonify({"ok": True})


@app.route("/hash-refresh", methods=["POST"])
@login_required
def hash_refresh():
    """Ambil ulang Next-Action hash dari platform (termasuk take/close dari
    halaman detail). Dipakai kalau redeploy bikin bot balas 400."""
    bot = _get_bot()
    if not bot or not bot.upstream_cookie:
        return jsonify({"ok": False, "error": "Not logged in to platform."}), 400
    # Dua tahap: hash take/close cuma ada di halaman detail, dan buat buka detail
    # butuh hash fetch yang berlaku. Kalau fetch sedang basi, refresh ini yang
    # bikin dia pulih — jadi urutannya wajib fetch dulu, detail belakangan.
    action_hash.refresh(bot.base_url, bot.upstream_cookie, log=bot.log)

    group_id = None
    try:
        # Pakai shift AKTIF, bukan SHIFT_OPTIONS[0]: shift 1 di jam 17:00 balik kosong,
        # jadi halaman detail nggak pernah ketemu dan hash take/close nggak ke-refresh.
        shift = cfg.shift_windows()[0][0]
        alarms = core.fetch_all_open_alarms(
            bot.base_url,
            bot.upstream_cookie,
            shift,
            page_size=1,
        )
        group_id = alarms[0].get("group_id") if alarms else None
    except core.ArgusError as exc:
        bot.log(f"Hash refresh: could not read an alarm for the detail page ({exc}).")

    changed = []
    if group_id:
        changed = action_hash.refresh(
            bot.base_url, bot.upstream_cookie, group_id=group_id, log=bot.log
        )
    return jsonify({"ok": True, "changed": changed, "detail_page": bool(group_id)})


@app.route("/status")
@login_required
def status():
    bot = _get_bot()
    # Shift ikut di-poll biar badge UI ganti sendiri pas pergantian shift,
    # nggak nunggu halaman di-refresh.
    shifts = cfg.shift_windows()
    clock = datetime.now(cfg.UPSTREAM_TZ).strftime("%H:%M:%S")
    if not bot:
        return jsonify(
            {
                "running": False,
                "logs": [],
                "stats": {},
                "last_cycle": "",
                "shift_windows": shifts,
                "clock": clock,
            }
        )
    return jsonify({**bot.snapshot(), "shift_windows": shifts, "clock": clock})


@app.route("/achievements")
@login_required
def achievements():
    return jsonify(achievement_progress(cfg.audit_verified_count()))


register_rules(app)


if __name__ == "__main__":
    # Localhost only (§5). Debug off biar nggak bocorin trace ke browser.
    app.run(host="127.0.0.1", port=5000, debug=False, threaded=True)
