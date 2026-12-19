"""Evaluasi satu sapuan alarm dan audit setiap mutasi yang terkirim."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from typing import Any

import argus_core as core
import config_store as cfg
from panel_state import BotState


def _limit_candidates(groups, max_close):
    total = sum(len(ids) for ids in groups.values())
    if not max_close or max_close < 0 or total <= max_close:
        return groups, total, 0
    trimmed = {}
    budget = max_close
    for key, ids in groups.items():
        if budget <= 0:
            break
        trimmed[key] = ids[:budget]
        budget -= len(trimmed[key])
    return trimmed, max_close, total - max_close


@dataclass
class AlarmCycle:
    """Konteks ownership dan audit terikat satu fetch window dan kebijakan worker."""

    bot: BotState
    cookie: str = field(repr=False)
    shift: str
    settings: dict[str, Any]
    date_from: str = ""
    date_to: str = ""
    last_days: str = "1"
    names: dict[str, str] = field(default_factory=dict, init=False)
    skip_take_ids: set[str] = field(default_factory=set, init=False)
    my_email: str = field(default="", init=False)

    def _fetch_options(self) -> dict[str, Any]:
        return dict(
            page_size=int(self.settings["page_size"]),
            date_from=self.date_from,
            date_to=self.date_to,
            last_days=self.last_days,
        )

    def run(self, max_close: int) -> int:
        whitelist = cfg.load_whitelist()
        protect = cfg.load_protect()
        self.my_email = core._norm(self.bot.username)
        alarms = core.fetch_all_open_alarms(
            self.bot.base_url,
            self.cookie,
            self.shift,
            status=core.STATUS_UNDEFINED,
            log=self.bot.log,
            **self._fetch_options(),
        )
        if not alarms:
            self.bot.log(
                "No Undefined alarms in this shift. (If the platform's Undefined tab is not "
                "empty, the shift string in config_store.SHIFTS probably doesn't match.)"
            )
            return 0
        groups, skipped, left, other = self._group_candidates(
            alarms, whitelist, protect
        )
        groups, total, deferred = _limit_candidates(groups, max_close)
        self.bot.log(
            f"Evaluation: {total} to mutate, {skipped} skipped, {left} left for manual review"
            + (f", {other} taken by other analysts" if other else "")
            + (
                f" ({len(self.skip_take_ids)} already taken by you, skipping take)"
                if self.skip_take_ids
                else ""
            )
            + (f", {deferred} deferred (limit {max_close}/sweep)." if deferred else ".")
        )
        if self.settings.get("dry_run", True):
            for (disposition, reason), ids in groups.items():
                self.bot.log(
                    f'DRY RUN — {len(ids)} {disposition} candidates, reason: "{reason}" IDs={ids}'
                )
            return total
        for index, ((disposition, reason), ids) in enumerate(groups.items()):
            if self.bot.stop_event.is_set():
                self.bot.log("Stop — cycle halted before next group.")
                break
            verified = self._mutate_group(
                disposition, reason, ids, delay_before_first=index > 0
            )
            with self.bot.lock:
                self.bot.stats["closed"] += len(verified)
        return total

    def _group_candidates(self, alarms, whitelist, protect):
        groups: dict[tuple[str, str], list[str]] = {}
        skipped = left = other = 0
        for alarm in alarms:
            action, reason = core.evaluate_alarm(
                alarm,
                whitelist,
                protect,
                bool(self.settings["protect_high_severity"]),
            )
            aid = str(alarm.get("_id"))
            name = alarm.get("alarm_name", "?")
            if action == "skip":
                skipped += 1
                self.bot.log(f"SKIP [{aid}] {name} — {reason}")
                continue
            if action not in {"close", "exclude"}:
                left += 1
                continue
            taker = core._norm(alarm.get("email"))
            if taker and taker != self.my_email:
                other += 1
                self.bot.log(
                    f"LEAVE [{aid}] {name} — taken by another analyst ({alarm.get('email')})"
                )
                continue
            if taker and taker == self.my_email:
                self.skip_take_ids.add(aid)
            disposition = (
                core.STATUS_EXCLUSION
                if action == "exclude"
                else core.STATUS_FALSE_POSITIVE
            )
            groups.setdefault((disposition, reason), []).append(aid)
            self.names[aid] = str(name)
        with self.bot.lock:
            self.bot.stats["skipped"] += skipped
            self.bot.stats["left"] += left
        return groups, skipped, left, other

    def confirm_owner(self, aid):
        refreshed = core.fetch_all_open_alarms(
            self.bot.base_url,
            self.cookie,
            self.shift,
            status=core.STATUS_UNDEFINED,
            log=None,
            **self._fetch_options(),
        )
        return any(
            str(alarm.get("_id")) == aid
            and core._norm(alarm.get("email")) == self.my_email
            for alarm in refreshed
        )

    def _mutation_options(self) -> dict[str, Any]:
        return dict(
            log=self.bot.log,
            should_stop=self.bot.stop_event.is_set,
            skip_take_ids=self.skip_take_ids,
            confirm_owner=self.confirm_owner,
            wait=self.bot.stop_event.wait,
            action_delay=(
                int(self.settings["action_delay_min_seconds"]),
                int(self.settings["action_delay_max_seconds"]),
            ),
        )

    def _mutate_group(self, disposition, reason, ids, *, delay_before_first=False):
        self.bot.log(f'Setting {len(ids)} alarms to {disposition}, reason: "{reason}"')
        submitted = core.close_alarms(
            self.bot.base_url,
            self.cookie,
            ids,
            reason,
            disposition=disposition,
            delay_before_first=delay_before_first,
            **self._mutation_options(),
        )
        verified = None
        use_suppress = disposition == core.STATUS_FALSE_POSITIVE and self.settings.get(
            "enable_suppress_fallback", False
        )
        try:
            verified, missing = core.verify_disposition(
                self.bot.base_url,
                self.cookie,
                sorted(submitted),
                self.shift,
                log=self.bot.log,
                disposition=disposition,
                **self._fetch_options(),
            )
            self.bot.log(
                f"  Verified {len(verified)}/{len(submitted)} moved to {disposition} tab."
            )
            if missing and use_suppress and not self.bot.stop_event.is_set():
                self.bot.log(
                    "  Waiting 2s, then re-verifying before suppress fallback."
                )
                if not self.bot.stop_event.wait(2):
                    retry, missing = core.verify_false_positive(
                        self.bot.base_url,
                        self.cookie,
                        sorted(missing),
                        self.shift,
                        log=self.bot.log,
                        **self._fetch_options(),
                    )
                    verified |= retry
        finally:
            self._audit(submitted, disposition, reason, verified=verified)
        if missing and use_suppress and not self.bot.stop_event.is_set():
            verified |= self._suppress_missing(sorted(missing), reason)
        return verified

    def _suppress_missing(self, ids, reason):
        self.bot.log(f"  {len(ids)} alarms did not move — trying suppress path.")
        submitted = core.suppress_alarms(
            self.bot.base_url,
            self.cookie,
            ids,
            reason,
            **self._mutation_options(),
        )
        verified = None
        try:
            verified, missing = core.verify_false_positive(
                self.bot.base_url,
                self.cookie,
                ids,
                self.shift,
                log=self.bot.log,
                **self._fetch_options(),
            )
        finally:
            self._audit(
                submitted,
                core.STATUS_FALSE_POSITIVE,
                reason,
                verified=verified,
                via="suppress",
            )
        self.bot.log(f"  Suppress verified {len(verified)}/{len(ids)} moved to FP tab.")
        if missing:
            self.bot.log(
                f"  WARNING: {len(missing)} still did not move (both FP and suppress failed): {sorted(missing)}"
            )
        return verified

    def _audit(self, ids, disposition, reason, *, verified=None, via="verdict"):
        """Gagal tulis audit menghentikan worker; jangan lanjut tanpa jejak."""
        ts = datetime.now().isoformat(timespec="seconds")
        cfg.append_audit(
            [
                {
                    "ts": ts,
                    "user": self.bot.username,
                    "alarm_id": aid,
                    "alarm_name": self.names.get(aid, ""),
                    "disposition": disposition,
                    "reason": reason,
                    "via": via,
                    "verified": None if verified is None else aid in verified,
                }
                for aid in sorted(ids)
            ]
        )


def _run_one_cycle(
    bot,
    cookie,
    shift,
    settings,
    *,
    max_close=None,
    date_from="",
    date_to="",
    last_days="1",
) -> int:
    budget = int(settings["max_close_per_cycle"]) if max_close is None else max_close
    return AlarmCycle(bot, cookie, shift, settings, date_from, date_to, last_days).run(
        budget
    )
