from __future__ import annotations

import json
import tempfile
import unittest
from contextlib import ExitStack
from pathlib import Path
from unittest.mock import patch

import app
import config_store as cfg
from alarm_cycle import AlarmCycle, _limit_candidates


class CycleCleanupTests(unittest.TestCase):
    def setUp(self):
        self.stack = ExitStack()
        self.addCleanup(self.stack.close)
        self.bot = app.BotState()
        self.bot.username = "analyst"
        self.settings = {
            **cfg.DEFAULT_SETTINGS,
            "dry_run": False,
            "protect_high_severity": False,
        }
        self.alarm = {
            "_id": "A",
            "alarm_name": "Alarm A",
            "client": "Tenant-A",
            "severity": "low",
        }
        self.whitelist = self.stack.enter_context(
            patch.object(
                cfg,
                "load_whitelist",
                return_value=[
                    {
                        "alarm_name_equals": "Alarm A",
                        "reason": "Benign",
                    }
                ],
            )
        )
        self.stack.enter_context(patch.object(cfg, "load_protect", return_value=[]))
        self.fetch = self.stack.enter_context(
            patch.object(app.core, "fetch_all_open_alarms", return_value=[self.alarm])
        )
        self.close = self.stack.enter_context(
            patch.object(app.core, "close_alarms", return_value={"A"})
        )
        self.verify = self.stack.enter_context(
            patch.object(app.core, "verify_disposition", return_value=({"A"}, set()))
        )
        self.suppress = self.stack.enter_context(
            patch.object(app.core, "suppress_alarms", return_value={"A"})
        )
        self.verify_fp = self.stack.enter_context(
            patch.object(app.core, "verify_false_positive")
        )
        self.audit = self.stack.enter_context(patch.object(cfg, "append_audit"))

    def run_cycle(self):
        return app._run_one_cycle(
            self.bot,
            "offline",
            "shift",
            self.settings,
            date_from="2026-12-19",
            date_to="2026-12-20",
            last_days="",
        )

    def test_budget_preserves_group_order_and_never_exceeds_cap(self):
        groups = {
            ("False Positive", "one"): ["A", "B"],
            ("Exclusion", "two"): ["C", "D"],
        }
        self.assertEqual(
            _limit_candidates(groups, 3),
            (
                {
                    ("False Positive", "one"): ["A", "B"],
                    ("Exclusion", "two"): ["C"],
                },
                3,
                1,
            ),
        )
        self.assertEqual(_limit_candidates(groups, 0), (groups, 4, 0))

    def test_owner_is_refetched_each_time_with_identical_window(self):
        cycle = AlarmCycle(
            self.bot, "offline", "shift", self.settings, "2026-12-19", "2026-12-20", ""
        )
        self.assertEqual(cycle.run(10), 1)
        check_owner = self.close.call_args.kwargs["confirm_owner"]
        self.fetch.return_value = [{**self.alarm, "email": "ANALYST"}]
        self.assertTrue(check_owner("A"))
        self.fetch.return_value = [{**self.alarm, "email": "other"}]
        self.assertFalse(check_owner("A"))
        self.assertEqual(self.fetch.call_count, 3)
        for call in self.fetch.call_args_list:
            self.assertEqual(call.kwargs["date_from"], "2026-12-19")
            self.assertEqual(call.kwargs["date_to"], "2026-12-20")
            self.assertEqual(call.kwargs["last_days"], "")
        self.assertEqual(self.verify.call_args.kwargs["date_from"], "2026-12-19")

    def test_audit_failure_stops_before_next_group(self):
        self.fetch.return_value = [
            self.alarm,
            {**self.alarm, "_id": "B", "alarm_name": "Alarm B"},
        ]
        self.whitelist.return_value.append(
            {"alarm_name_equals": "Alarm B", "reason": "Second"}
        )
        self.audit.side_effect = OSError("read-only fixture")
        with self.assertRaises(OSError):
            self.run_cycle()
        self.close.assert_called_once()
        self.assertEqual(self.bot.stats["closed"], 0)

    def test_failed_verify_still_audits_unknown_outcome(self):
        self.verify.side_effect = app.core.ArgusError("offline verify failure")
        with self.assertRaises(app.core.ArgusError):
            self.run_cycle()
        self.assertIsNone(self.audit.call_args.args[0][0]["verified"])
        self.suppress.assert_not_called()

    def test_stop_before_group_blocks_all_mutation(self):
        self.bot.stop_event.set()
        self.run_cycle()
        self.close.assert_not_called()
        self.audit.assert_not_called()

    def test_suppress_requires_second_verification_and_audits_both_paths(self):
        self.settings["enable_suppress_fallback"] = True
        self.verify.return_value = (set(), {"A"})
        self.verify_fp.side_effect = [(set(), {"A"}), ({"A"}, set())]
        with patch.object(self.bot.stop_event, "wait", return_value=False) as wait:
            self.run_cycle()
        wait.assert_called_once_with(2)
        self.suppress.assert_called_once()
        self.assertEqual(self.verify_fp.call_count, 2)
        self.assertEqual(
            [call.args[0][0]["via"] for call in self.audit.call_args_list],
            ["verdict", "suppress"],
        )
        self.assertEqual(self.bot.stats["closed"], 1)

    def test_second_verification_prevents_unnecessary_suppress(self):
        self.settings["enable_suppress_fallback"] = True
        self.verify.return_value = (set(), {"A"})
        self.verify_fp.return_value = ({"A"}, set())
        with patch.object(self.bot.stop_event, "wait", return_value=False):
            self.run_cycle()
        self.suppress.assert_not_called()
        self.assertTrue(self.audit.call_args.args[0][0]["verified"])

    def test_stop_during_fallback_wait_prevents_suppress(self):
        self.settings["enable_suppress_fallback"] = True
        self.verify.return_value = (set(), {"A"})

        def stop(_seconds):
            self.bot.stop_event.set()
            return True

        with patch.object(self.bot.stop_event, "wait", side_effect=stop):
            self.run_cycle()
        self.verify_fp.assert_not_called()
        self.suppress.assert_not_called()


class AuditCountCleanupTests(unittest.TestCase):
    def test_high_water_write_failure_warns_and_keeps_display_available(self):
        with (
            tempfile.TemporaryDirectory() as directory,
            patch.object(
                cfg,
                "AUDIT_PATH",
                str(Path(directory) / "audit.jsonl"),
            ),
            patch.object(cfg, "STATS_PATH", str(Path(directory) / "stats.json")),
        ):
            Path(cfg.AUDIT_PATH).write_text(
                json.dumps({"alarm_id": "A", "verified": True}) + "\n"
            )
            with (
                patch.object(cfg, "_write_high_water", side_effect=OSError("fixture")),
                self.assertLogs("config_store", level="WARNING"),
            ):
                self.assertEqual(cfg.audit_verified_count(), 1)


if __name__ == "__main__":
    unittest.main()
