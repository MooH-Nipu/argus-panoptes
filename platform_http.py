"""Transport server action dan login credentials platform."""

from __future__ import annotations

import json
import logging
import time
from dataclasses import dataclass
from typing import Any
from urllib.parse import quote, urlparse

import httpx

DEFAULT_TIMEOUT = 30.0
MAX_RETRIES = 3
RETRY_BACKOFF = 2.0
ALARM_PATH = "/x-alarm"
BROWSER_UA = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/146.0.0.0 Safari/537.36"
)
_CHROME_HINTS = {
    "Sec-Ch-Ua": '"Not-A.Brand";v="24", "Chromium";v="146"',
    "Sec-Ch-Ua-Mobile": "?0",
    "Sec-Ch-Ua-Platform": '"Windows"',
}


class ArgusError(Exception):
    """Error komunikasi platform."""


class LoginError(ArgusError):
    """Kredensial ditolak atau flow login berubah."""


class ArgusAuthError(ArgusError):
    """Sesi tidak valid; retry tidak memperbaikinya."""


class ArgusParseError(ArgusError):
    """Respons bukan RSC yang diharapkan; jangan retry mutasi."""


class ArgusTransientError(ArgusError):
    """Platform sementara menolak action, bukan hash basi."""


class ArgusStaleAction(ArgusError):
    """Server menolak Next-Action setelah redeploy."""


def parse_rsc_response(raw_text: str) -> Any:
    for line in raw_text.splitlines():
        if line.startswith("1:"):
            return json.loads(line[2:])
    raise ArgusParseError("RSC response has no '1:' data line.")


def _origin(base_url: str) -> str:
    parsed = urlparse(base_url.strip())
    if parsed.scheme and parsed.netloc:
        return f"{parsed.scheme}://{parsed.netloc}"
    return base_url.rstrip("/")


def alarm_detail_path(group_id: str | int | None) -> str | None:
    """Encode an upstream group ID as a single detail-route segment."""
    if not isinstance(group_id, (str, int)) or isinstance(group_id, bool):
        return None
    segment = str(group_id)
    if not segment.strip() or segment in (".", ".."):
        return None
    return f"{ALARM_PATH}/{quote(segment, safe='')}"


@dataclass(frozen=True)
class ActionRequest:
    """Payload dan kebijakan retry satu request tidak berubah antar-attempt."""

    action: str
    payload: Any
    referer_path: str = ALARM_PATH
    retry_transient: bool = True

    def send(self, client, base_url, cookie):
        origin = _origin(base_url)
        url = origin + "/" + self.referer_path.lstrip("/")
        headers = {
            "Content-Type": "text/plain;charset=UTF-8",
            "Next-Action": self.action,
            "Origin": origin,
            "Referer": url,
            "Cookie": cookie,
        }
        body = json.dumps(self.payload)
        attempts = MAX_RETRIES if self.retry_transient else 1
        for attempt in range(1, attempts + 1):
            try:
                response = client.post(
                    url, headers=headers, content=body, timeout=DEFAULT_TIMEOUT
                )
                self._check_response(response, url)
                return parse_rsc_response(response.text)
            except (
                ArgusParseError,
                ArgusAuthError,
                ArgusStaleAction,
                ArgusTransientError,
            ):
                raise
            except (httpx.TransportError, ArgusError):
                if attempt >= attempts:
                    raise
                time.sleep(RETRY_BACKOFF * attempt)
        raise ArgusError("Server action exhausted its retry budget.")

    def _check_response(self, response, url):
        status = response.status_code
        if status >= 500:
            raise ArgusError(f"Server error {status} from platform.")
        if status == 403:
            raise ArgusAuthError(
                "403 Forbidden — session likely expired or Next-Action hash changed."
            )
        if status in (409, 429):
            raise ArgusTransientError(
                f"HTTP {status} from {url}: {response.text[:300]!r}"
            )
        if status == 400:
            raise ArgusStaleAction(f"HTTP 400 from {url}: {response.text[:300]!r}")
        if status >= 400:
            raise ArgusParseError(f"HTTP {status} from {url}: {response.text[:300]!r}")


def _login_headers(base_url: str, *, nav: bool = False) -> dict[str, str]:
    origin = _origin(base_url)
    common = {
        "User-Agent": BROWSER_UA,
        "Accept-Language": "en-US,en;q=0.9",
        **_CHROME_HINTS,
    }
    if nav:
        return {
            **common,
            "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,image/apng,*/*;q=0.8",
            "Sec-Fetch-Site": "none",
            "Sec-Fetch-Mode": "navigate",
            "Sec-Fetch-Dest": "document",
            "Upgrade-Insecure-Requests": "1",
        }
    return {
        **common,
        "Accept": "*/*",
        "Referer": f"{origin}/auth/login",
        "Sec-Fetch-Site": "same-origin",
        "Sec-Fetch-Mode": "cors",
        "Sec-Fetch-Dest": "empty",
        "Priority": "u=1, i",
    }


def login(base_url: str, username: str, password: str, new_client) -> str:
    base = _origin(base_url)
    with new_client(http2=True) as client:
        # Navigasi menyiapkan callback cookie; CSRF dan credentials tetap wajib sukses.
        try:
            client.get(f"{base}/auth/login", headers=_login_headers(base, nav=True))
            client.get(
                f"{base}/api/auth/signin",
                params={"callbackUrl": f"{base}/auth/login"},
                headers=_login_headers(base),
            )
            client.get(
                f"{base}/api/auth/providers",
                headers={**_login_headers(base), "Content-Type": "application/json"},
            )
        except httpx.HTTPError:
            logging.getLogger(__name__).warning(
                "Login navigation failed; trying credentials flow."
            )
        csrf = client.get(
            f"{base}/api/auth/csrf",
            headers={**_login_headers(base), "Content-Type": "application/json"},
        )
        csrf.raise_for_status()
        try:
            token = csrf.json()["csrfToken"]
        except (json.JSONDecodeError, KeyError) as exc:
            raise LoginError(f"Failed to get csrfToken: {exc}") from exc
        # Nilai login_method harus persis Basic, bukan basic.
        form = {
            "username": username,
            "password": password,
            "login_method": "Basic",
            "client": "",
            "otp_code": "0",
            "redirect": "false",
            "csrfToken": token,
            "callbackUrl": f"{base}/auth/login",
            "json": "true",
        }
        response = client.post(
            f"{base}/api/auth/callback/credentials",
            data=form,
            headers={**_login_headers(base), "Origin": base},
        )
        if response.status_code >= 400:
            body = " ".join((response.text or "").split())[:300]
            raise LoginError(
                f"Platform rejected login (HTTP {response.status_code}). Response: {body or '<empty>'}"
            )
        cookie = _extract_session_cookie(client.cookies)
        if not cookie:
            raise LoginError(
                "Login failed — no session token found. Check username/password, or the platform login flow may have changed."
            )
        return cookie


def _extract_session_cookie(jar: httpx.Cookies) -> str:
    prefixes = ("next-auth.session-token", "__Secure-next-auth.session-token")
    if not any(name.startswith(prefixes) for name in jar):
        return ""
    return "; ".join(f"{name}={value}" for name, value in jar.items())
