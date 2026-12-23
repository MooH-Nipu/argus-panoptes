"""Prioritas client dicek ulang antar alarm; jangan potong transaksi berjalan."""

from contextlib import ExitStack
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import app


class ClientPriorityTests(unittest.TestCase):
    def setUp(self):
        self.stack = ExitStack()
        self.addCleanup(self.stack.close)
        directory = Path(self.stack.enter_context(tempfile.TemporaryDirectory()))
        for name, filename in (
            ("AUDIT_PATH", "audit.jsonl"),
            ("STATS_PATH", "stats.json"),
        ):
            self.stack.enter_context(
                patch.object(app.cfg, name, str(directory / filename))
            )
        self.bot = app.BotState()
        self.bot.username = "analyst"
        self.bot.base_url = "https://192.168.20.20"
        self.stack.enter_context(
            patch.object(self.bot.stop_event, "wait", return_value=False)
        )
        self.settings = {
            **app.cfg.DEFAULT_SETTINGS,
            "fast_poll_clients": ["PRIORITY"],
            "dry_run": False,
            "action_delay_min_seconds": 11,
            "action_delay_max_seconds": 23,
        }
        self.stack.enter_context(
            patch.object(
                app.cfg,
                "load_whitelist",
                return_value=[
                    {"alarm_name_equals": "Known", "reason": "Approved"},
                ],
            )
        )
        self.stack.enter_context(
            patch.object(
                app.cfg,
                "load_protect",
                return_value=[
                    {"agent_name_equals": "protected", "reason": "Manual"},
                ],
            )
        )
        self.sent = []
        self.events = []

        def close(base, cookie, ids, reason, **options):
            self.sent.extend(ids)
            self.events.append(("close", ids[0]))
            return set(ids)

        def verify(base, cookie, ids, shift, **options):
            if ids:
                self.events.append(("verify", ids[0]))
            return set(ids), set()

        self.real_close = app.core.close_alarms
        self.close = self.stack.enter_context(
            patch.object(app.core, "close_alarms", side_effect=close)
        )
        self.stack.enter_context(
            patch.object(app.core, "verify_disposition", side_effect=verify)
        )

    @staticmethod
    def alarm(aid, client="OTHER", **fields):
        return {
            "_id": aid,
            "client": client,
            "alarm_name": "Known",
            "severity": "low",
            **fields,
        }

    def run_cycle(self, pages, *, cap=10, **settings):
        iterator = iter(pages)
        last = [pages[-1]]

        def fetch(*args, **kwargs):
            self.events.append(("fetch", tuple(self.sent)))
            if self.sent:
                records = [
                    json.loads(line)
                    for line in Path(app.cfg.AUDIT_PATH).read_text().splitlines()
                ]
                self.assertEqual([row["alarm_id"] for row in records], self.sent)
            last[0] = next(iterator, last[0])
            return last[0]

        self.fetch = self.stack.enter_context(
            patch.object(app.core, "fetch_all_open_alarms", side_effect=fetch)
        )
        return app._run_one_cycle(
            self.bot, "offline", "active", {**self.settings, **settings}, max_close=cap
        )

    def test_selected_client_first_before_budget_and_shared_reason(self):
        normal = self.alarm("normal")
        priority = self.alarm("priority", " priority ")
        self.assertEqual(self.run_cycle([[normal, priority]], cap=1), 1)
        self.assertEqual(self.sent, ["priority"])

    def test_new_priority_interrupts_backlog_only_after_current_verified_and_audited(
        self,
    ):
        one, two, three = [self.alarm(aid) for aid in ("one", "two", "three")]
        priority = self.alarm("urgent", "PRIORITY")
        self.assertEqual(
            self.run_cycle(
                [
                    [one, two, three],
                    [priority, two, three],
                    [priority, two, three],
                    [priority, three],
                ],
                cap=4,
            ),
            4,
        )
        self.assertEqual(self.sent, ["one", "urgent", "two", "three"])
        self.assertLess(
            self.events.index(("verify", "one")), self.events.index(("fetch", ("one",)))
        )
        records = [
            json.loads(line)
            for line in Path(app.cfg.AUDIT_PATH).read_text().splitlines()
        ]
        self.assertEqual([row["alarm_id"] for row in records], self.sent)
        self.assertTrue(all(row["verified"] for row in records))
        self.assertTrue(
            all(
                call.kwargs["action_delay"] == (11, 23)
                for call in self.close.call_args_list
            )
        )
        self.assertEqual(
            [call.kwargs["delay_before_first"] for call in self.close.call_args_list],
            [False, False, False, False],
        )

    def test_no_new_normal_client_alert_is_added_to_current_sweep(self):
        one, two, new = [self.alarm(aid) for aid in ("one", "two", "new")]
        self.run_cycle([[one, two], [new, two], [new]])
        self.assertEqual(self.sent, ["one", "two"])

    def test_protect_whitelist_other_owner_and_duplicate_ids_still_apply(self):
        normal = self.alarm("normal")
        priority = self.alarm("valid", "PRIORITY")
        rows = [
            normal,
            self.alarm("high", "PRIORITY", severity="critical"),
            self.alarm("protected", "PRIORITY", agent_name="protected"),
            self.alarm("manual", "PRIORITY", alarm_name="Unknown"),
            self.alarm("owned", "PRIORITY", email="someone-else"),
            priority,
            priority,
        ]
        self.run_cycle([rows])
        self.assertEqual(self.sent, ["valid", "normal"])
        self.assertEqual(self.bot.stats["skipped"], 2)
        self.assertEqual(self.bot.stats["left"], 1)

    def test_priority_cap_is_shared_not_a_fresh_cap_per_recheck(self):
        one, two = self.alarm("one"), self.alarm("two")
        priority = self.alarm("urgent", "PRIORITY")
        self.assertEqual(self.run_cycle([[one, two], [priority, two]], cap=2), 2)
        self.assertEqual(self.sent, ["one", "urgent"])
        self.assertEqual(self.fetch.call_count, 2)

    def test_failed_selected_attempt_is_not_retried_on_lagging_rechecks(self):
        self.close.side_effect = lambda base, cookie, ids, reason, **options: set()
        rows = [self.alarm("priority", "PRIORITY"), self.alarm("normal")]
        self.assertEqual(self.run_cycle([rows]), 2)
        self.assertEqual(
            [call.args[2] for call in self.close.call_args_list],
            [["priority"], ["normal"]],
        )

    def test_stop_after_current_alarm_blocks_recheck_and_next_take(self):
        def close(base, cookie, ids, reason, **options):
            self.sent.extend(ids)
            self.bot.stop_event.set()
            return set(ids)

        self.close.side_effect = close
        self.run_cycle([[self.alarm("one"), self.alarm("two")]])
        self.assertEqual(self.sent, ["one"])
        self.assertEqual(self.fetch.call_count, 1)

    def test_auth_error_on_recheck_stops_without_next_normal_mutation(self):
        calls = [0]

        def fetch(*args, **kwargs):
            calls[0] += 1
            if calls[0] > 1:
                raise app.core.ArgusAuthError("Expired")
            return [self.alarm("one"), self.alarm("two")]

        self.stack.enter_context(
            patch.object(app.core, "fetch_all_open_alarms", side_effect=fetch)
        )
        with self.assertRaises(app.core.ArgusAuthError):
            app._run_one_cycle(self.bot, "offline", "active", self.settings)
        self.assertEqual(self.sent, ["one"])

    def test_dry_run_predicts_priority_order_without_mutations_or_audit(self):
        self.assertEqual(
            self.run_cycle(
                [[self.alarm("normal"), self.alarm("priority", "PRIORITY")]],
                dry_run=True,
                cap=1,
            ),
            1,
        )
        self.close.assert_not_called()
        self.assertFalse(Path(app.cfg.AUDIT_PATH).exists())
        self.assertTrue(any("IDs=['priority']" in line for line in self.bot.logs))

    def test_empty_client_list_keeps_original_batched_sweep(self):
        self.run_cycle([[self.alarm("one"), self.alarm("two")]], fast_poll_clients=[])
        self.assertEqual(self.close.call_count, 1)
        self.assertEqual(self.close.call_args.args[2], ["one", "two"])
        self.assertEqual(self.fetch.call_count, 1)

    def test_busy_recheck_keeps_progress_without_mutating_next_normal(self):
        self.stack.enter_context(
            patch.object(
                app.core,
                "fetch_all_open_alarms",
                side_effect=[
                    [self.alarm("one"), self.alarm("two")],
                    app.core.ArgusTransientError("Busy"),
                ],
            )
        )
        self.assertEqual(
            app._run_one_cycle(self.bot, "offline", "active", self.settings), 1
        )
        self.assertEqual(self.sent, ["one"])

    def test_stale_recheck_cannot_restart_sweep_with_fresh_budget(self):
        self.stack.enter_context(
            patch.object(
                app.core,
                "fetch_all_open_alarms",
                side_effect=[
                    [self.alarm("one"), self.alarm("two")],
                    app.core.ArgusStaleAction("Changed"),
                ],
            )
        )
        with self.assertRaises(app.core.ArgusError) as error:
            app._run_window(
                self.bot,
                "offline",
                ("active", "2026-12-23", "2026-12-23"),
                self.settings,
                budget=2,
            )
        self.assertNotIsInstance(error.exception, app.core.ArgusStaleAction)
        self.assertEqual(self.sent, ["one"])

    def test_fresh_owner_and_protection_replace_stale_normal_snapshot(self):
        one, two = self.alarm("one"), self.alarm("two")
        self.run_cycle([[one, two], [self.alarm("two", email="someone-else")]])
        self.assertEqual(self.sent, ["one"])

    def test_missing_ids_are_not_mutated(self):
        missing = self.alarm(None, "PRIORITY")
        self.run_cycle([[missing, self.alarm("valid")]])
        self.assertEqual(self.sent, ["valid"])

    def test_real_mutation_batch_preserves_take_verdict_order_and_random_waits(self):
        self.close.side_effect = self.real_close
        self.stack.enter_context(patch.object(app.core, "_new_client"))
        waits = []
        self.stack.enter_context(
            patch.object(
                self.bot.stop_event,
                "wait",
                side_effect=lambda seconds: waits.append(seconds) or False,
            )
        )
        self.stack.enter_context(
            patch.object(app.core.secrets, "randbelow", return_value=4)
        )
        sent, taken, actions = [], set(), []

        def send(client, base, cookie, request):
            aid = (
                request.payload[0][0]
                if request.action == app.core.ACTION_CLOSE
                else request.payload[0]
            )
            actions.append((request.action, aid))
            if request.action == app.core.ACTION_CLOSE:
                sent.append(aid)
            else:
                taken.add(aid)
            return {"ok": True}

        self.stack.enter_context(
            patch.object(app.core, "_call_server_action", side_effect=send)
        )
        one, two, urgent = (
            self.alarm("one"),
            self.alarm("two"),
            self.alarm("urgent", "PRIORITY"),
        )

        def fetch(*args, **kwargs):
            rows = [one, two] if not sent else [urgent, two]
            return [
                {**row, "email": "analyst" if row["_id"] in taken else ""}
                for row in rows
            ]

        self.stack.enter_context(
            patch.object(app.core, "fetch_all_open_alarms", side_effect=fetch)
        )
        app._run_one_cycle(self.bot, "offline", "active", self.settings, max_close=3)
        self.assertEqual(sent, ["one", "urgent", "two"])
        self.assertEqual(waits, [15] * 5)
        self.assertEqual(
            actions,
            [
                step
                for aid in sent
                for step in [
                    (app.core.ACTION_TAKE[0], aid),
                    (app.core.ACTION_CLOSE, aid),
                ]
            ],
        )


if __name__ == "__main__":
    unittest.main()
