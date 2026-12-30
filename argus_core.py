"""HTTP client platform, pagination, dan mutasi alarm per-ID."""

from __future__ import annotations

import importlib.util
import secrets
import time
from collections.abc import Mapping
from contextlib import nullcontext
from dataclasses import dataclass, field
from typing import Any, Callable, Optional

import httpx

import platform_http
from alarm_rules import DISPOSITIONS as DISPOSITIONS
from alarm_rules import HIGH_SEVERITIES as HIGH_SEVERITIES
from alarm_rules import STATUS_EXCLUSION as STATUS_EXCLUSION
from alarm_rules import STATUS_FALSE_POSITIVE as STATUS_FALSE_POSITIVE
from alarm_rules import STATUS_UNDEFINED as STATUS_UNDEFINED
from alarm_rules import _as_int as _as_int
from alarm_rules import _match_rule as _match_rule
from alarm_rules import _norm as _norm
from alarm_rules import evaluate_alarm as evaluate_alarm
from platform_http import ALARM_PATH as ALARM_PATH
from platform_http import BROWSER_UA as BROWSER_UA
from platform_http import DEFAULT_TIMEOUT as DEFAULT_TIMEOUT
from platform_http import MAX_RETRIES as MAX_RETRIES
from platform_http import RETRY_BACKOFF as RETRY_BACKOFF
from platform_http import ActionRequest
from platform_http import ArgusAuthError as ArgusAuthError
from platform_http import ArgusError as ArgusError
from platform_http import ArgusParseError as ArgusParseError
from platform_http import ArgusStaleAction as ArgusStaleAction
from platform_http import ArgusTransientError as ArgusTransientError
from platform_http import LoginError as LoginError
from platform_http import _origin as _origin
from platform_http import parse_rsc_response as parse_rsc_response

# Identifier action harus bisa diperbarui oleh action_hash saat platform redeploy.
ACTION_FETCH = "40de15dd0b9a75a8b540564a38a896be6b2d975029"
ACTION_CLOSE = "783bea1be3c3866aa0e2a75a4ab5433d1104477657"
ACTION_TAKE = ["400b9bdc7e6097f8532cb431d208d5f0af723cab53"]
REASON_MAX_LEN = 250
WHITELIST_CATEGORY = "Whitelist"
SUPPRESS_TRACK_BY = ("src_ip", "dest_ip")
VERIFY_RETRIES = 2
VERIFY_RETRY_DELAY = 4.0


def _h2_available() -> bool:
    return importlib.util.find_spec("h2") is not None


def _new_client(http2: bool = False) -> httpx.Client:
    # TLS self-signed diterima untuk platform private-IP yang disetujui operator.
    options: dict[str, Any] = dict(
        follow_redirects=False, timeout=DEFAULT_TIMEOUT, verify=False
    )
    if http2 and _h2_available():
        options["http2"] = True
    return httpx.Client(**options)


def _call_server_action(client, base_url, cookie, request: ActionRequest) -> Any:
    return request.send(client, base_url, cookie)


def login(base_url: str, username: str, password: str) -> str:
    return platform_http.login(base_url, username, password, _new_client)


@dataclass(frozen=True)
class AlarmQuery:
    shift_time: str
    page_size: int = 100
    status: str = STATUS_UNDEFINED
    date_from: str = ""
    date_to: str = ""
    last_days: str = "1"

    def payload(self, page):
        start = (self.date_from or "").strip()
        end = (self.date_to or "").strip()
        use_range = bool(start and end)
        return [
            {
                "size": str(self.page_size),
                "page": str(page),
                "date_to": end if use_range else "",
                "date_from": start if use_range else "",
                "client": "",
                "last_days": "" if use_range else (self.last_days or "1"),
                "search": "",
                "filter": {"filters": [{"field": "", "value": "", "operator": ""}]},
                "severity": "",
                "shift_time": self.shift_time,
                "status": self.status,
            }
        ]


def fetch_alarms_page(client, base_url, cookie, query: AlarmQuery, *, page=1):
    result = _call_server_action(
        client, base_url, cookie, ActionRequest(ACTION_FETCH, query.payload(page))
    )
    if not isinstance(result, dict):
        raise ArgusError(
            f"Unexpected fetch response format. Got {type(result).__name__}, "
            "expected dict. Platform response format likely changed."
        )
    return result


def fetch_all_open_alarms(
    base_url: str,
    cookie: str,
    shift_time: str,
    page_size: int = 100,
    status: str = STATUS_UNDEFINED,
    log: Optional[Callable[[str], None]] = None,
    date_from: str = "",
    date_to: str = "",
    last_days: str = "1",
    client: Optional[httpx.Client] = None,
) -> list[dict[str, Any]]:
    alarms = []
    query = AlarmQuery(shift_time, page_size, status, date_from, date_to, last_days)
    scope = nullcontext(client) if client else _new_client()
    with scope as http:
        first = fetch_alarms_page(http, base_url, cookie, query)
        alarms.extend(first.get("data", []) or [])
        pages = int(first.get("totalPages", 1) or 1)
        if log:
            log(f"Fetch '{status}': {first.get('totalItems', '?')} item, {pages} page.")
        for page in range(2, pages + 1):
            data = fetch_alarms_page(http, base_url, cookie, query, page=page)
            alarms.extend(data.get("data", []) or [])
            if log:
                log(f"  page {page}/{pages} ok ({len(alarms)} collected).")
    return alarms


def _take_alarm(client, base_url, cookie, aid, referer_path=ALARM_PATH) -> None:
    for action in ACTION_TAKE:
        _call_server_action(
            client,
            base_url,
            cookie,
            ActionRequest(action, [aid], referer_path=referer_path, retry_transient=False),
        )


def _wait_random_delay(action_delay, wait, log, label) -> bool:
    low, high = action_delay
    if not 0 <= low <= high:
        raise ValueError("Invalid action delay range.")
    seconds = low + secrets.randbelow(high - low + 1)
    if seconds == 0:
        return False
    if log:
        log(f"  Random delay {seconds}s {label}.")
    if wait:
        return bool(wait(seconds))
    time.sleep(seconds)
    return False


def _build_suppress_config(ids):
    return [
        {
            "isSelected": False,
            "group_id": aid,
            "type": "suppress",
            "track_by": track_by,
            "count": "",
            "seconds": "",
            "is_subnet": False,
        }
        for track_by in SUPPRESS_TRACK_BY
        for aid in ids
    ]


@dataclass
class MutationBatch:
    """Satu HTTP client, kebijakan Stop, dan set claim dibagi dalam satu batch."""

    base_url: str
    cookie: str = field(repr=False)
    reason: str
    log: Optional[Callable[[str], None]] = None
    should_stop: Optional[Callable[[], bool]] = None
    skip_take_ids: Optional[set[str]] = None
    confirm_owner: Optional[Callable[[str], bool]] = None
    disposition: str = STATUS_FALSE_POSITIVE
    wait: Optional[Callable[[float], bool]] = None
    action_delay: tuple[int, int] = (0, 0)
    delay_before_first: bool = False
    suppress: bool = False
    group_ids: Mapping[str, str | int | None] | None = None
    submitted: set[str] = field(default_factory=set, init=False)
    total: int = field(default=0, init=False)

    def _stopped(self):
        return bool(self.should_stop and self.should_stop())

    def _log(self, message):
        if self.log:
            self.log(message)

    def run(self, ids):
        if not ids:
            return set()
        if self.confirm_owner is None:
            raise ValueError("confirm_owner is required for mutation.")
        if self.disposition not in DISPOSITIONS:
            raise ValueError(f"Invalid disposition: {self.disposition}")
        self.reason = (self.reason or "")[:REASON_MAX_LEN]
        self.total = len(ids)
        if self.skip_take_ids is None and not self.suppress:
            self.skip_take_ids = set()
        with _new_client() as client:
            self._run(client, ids)
        return self.submitted

    def _run(self, client, ids):
        for index, aid in enumerate(ids):
            if (index or self.delay_before_first) and _wait_random_delay(
                self.action_delay,
                self.wait,
                self.log,
                "before next alarm",
            ):
                break
            if self._stopped():
                label = "suppress" if self.suppress else "close"
                self._log(
                    f"  Stop — {label} halted ({len(self.submitted)}/{len(ids)} sent)."
                )
                break
            try:
                if not self._send_one(client, aid):
                    break
            except ArgusError as exc:
                label = "suppress " if self.suppress else ""
                self._log(f"  FAILED {label}[{aid}]: {exc}")

    def _claim(self, client, aid, referer_path):
        if self.skip_take_ids and aid in self.skip_take_ids:
            if not self.suppress:
                self._log(f"  [{aid}] already taken by you, skipping take.")
            return True
        _take_alarm(client, self.base_url, self.cookie, aid, referer_path)
        if self.skip_take_ids is not None:
            self.skip_take_ids.add(aid)
        if _wait_random_delay(
            self.action_delay, self.wait, self.log, f"after take [{aid}] before verdict"
        ):
            return False
        return not self._stopped()

    def _send_one(self, client, aid):
        group_id = self.group_ids.get(str(aid)) if self.group_ids else None
        referer_path = platform_http.alarm_detail_path(group_id) or ALARM_PATH
        if not self._claim(client, aid, referer_path):
            return False
        if not self.confirm_owner(aid):
            label = "suppress " if self.suppress else ""
            self._log(
                f"  FAILED {label}[{aid}]: ownership not confirmed before mutation."
            )
            return True
        if self._stopped():
            return False
        payload = [[aid], self.disposition, self.reason]
        if self.suppress:
            payload = [
                [aid],
                WHITELIST_CATEGORY,
                self.reason,
                _build_suppress_config([aid]),
            ]
        _call_server_action(
            client,
            self.base_url,
            self.cookie,
            ActionRequest(
                ACTION_CLOSE, payload, referer_path=referer_path, retry_transient=False
            ),
        )
        self.submitted.add(aid)
        label = "suppress" if self.suppress else f"take+{self.disposition}"
        self._log(f"  {label} [{aid}] ok ({len(self.submitted)}/{self.total}).")
        return True


def close_alarms(
    base_url,
    cookie,
    ids,
    reason,
    log=None,
    should_stop=None,
    skip_take_ids=None,
    confirm_owner=None,
    disposition=STATUS_FALSE_POSITIVE,
    wait=None,
    action_delay=(0, 0),
    delay_before_first=False,
    *,
    group_ids=None,
):
    return MutationBatch(
        base_url,
        cookie,
        reason,
        log,
        should_stop,
        skip_take_ids,
        confirm_owner,
        disposition,
        wait,
        action_delay,
        delay_before_first,
        group_ids=group_ids,
    ).run(ids)


def suppress_alarms(
    base_url,
    cookie,
    ids,
    reason,
    log=None,
    should_stop=None,
    skip_take_ids=None,
    confirm_owner=None,
    wait=None,
    action_delay=(0, 0),
    delay_before_first=False,
    *,
    group_ids=None,
):
    return MutationBatch(
        base_url,
        cookie,
        reason,
        log,
        should_stop,
        skip_take_ids,
        confirm_owner,
        wait=wait,
        action_delay=action_delay,
        delay_before_first=delay_before_first,
        suppress=True,
        group_ids=group_ids,
    ).run(ids)


def verify_disposition(
    base_url,
    cookie,
    ids,
    shift_time,
    page_size=100,
    log=None,
    date_from="",
    date_to="",
    last_days="1",
    disposition=STATUS_FALSE_POSITIVE,
):
    if not ids:
        return (set(), set())
    if disposition not in DISPOSITIONS:
        raise ValueError(f"Invalid disposition: {disposition}")
    wanted = {str(aid) for aid in ids}
    for attempt in range(VERIFY_RETRIES + 1):
        alarms = fetch_all_open_alarms(
            base_url,
            cookie,
            shift_time,
            page_size=page_size,
            status=disposition,
            log=None,
            date_from=date_from,
            date_to=date_to,
            last_days=last_days,
        )
        moved = {str(alarm.get("_id")) for alarm in alarms}
        verified, missing = wanted & moved, wanted - moved
        if not missing:
            break
        if attempt < VERIFY_RETRIES:
            time.sleep(VERIFY_RETRY_DELAY)
    if log and missing:
        log(
            f"  WARNING: {len(missing)} IDs not found in {disposition} tab: {sorted(missing)}"
        )
    return (verified, missing)


def verify_false_positive(*args, **kwargs):
    return verify_disposition(*args, **kwargs, disposition=STATUS_FALSE_POSITIVE)
