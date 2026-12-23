"""Fast poll hanya mengubah jadwal discovery, bukan aturan atau pacing mutasi."""

from contextlib import ExitStack
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import app


class FastPollTests(unittest.TestCase):
    def setUp(self):
        self.stack = ExitStack()
        self.addCleanup(self.stack.close)
        directory = Path(self.stack.enter_context(tempfile.TemporaryDirectory()))
        for name, filename in (
            ("SETTINGS_PATH", "settings.yaml"),
            ("WHITELIST_PATH", "whitelist.yaml"),
            ("PROTECT_PATH", "protect_list.yaml"),
            ("AUDIT_PATH", "audit.jsonl"),
            ("STATS_PATH", "stats.json"),
        ):
            self.stack.enter_context(
                patch.object(app.cfg, name, str(directory / filename))
            )
        self.bot = app.BotState()
        self.bot.username = "analyst"
        self.bot.base_url = "https://192.168.20.20"
        self.settings = {**app.cfg.DEFAULT_SETTINGS, "fast_poll_clients": ["DP-TASPEN"]}

    def validate(self, value):
        return app.validate_start_settings(
            {
                "poll_interval_seconds": "30",
                "max_close_per_cycle": "10",
                "fast_poll_clients": value,
            },
            app.cfg.DEFAULT_SETTINGS,
        )

    def clock(self):
        now = [0.0]
        self.stack.enter_context(
            patch.object(app.time, "time", side_effect=lambda: now[0])
        )
        self.stack.enter_context(
            patch.object(app.time, "monotonic", side_effect=lambda: now[0])
        )

        def wait(seconds):
            now[0] += seconds
            return self.bot.stop_event.is_set()

        self.stack.enter_context(
            patch.object(self.bot.stop_event, "wait", side_effect=wait)
        )
        return now

    def cycle(self, alarms, *, fast_clients=("DP-TASPEN",), **settings):
        self.stack.enter_context(
            patch.object(app.core, "fetch_all_open_alarms", return_value=alarms)
        )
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
        return app._run_one_cycle(
            self.bot,
            "cookie",
            "active",
            {**self.settings, **settings},
            fast_clients=fast_clients,
        )

    @staticmethod
    def alarm(aid, client, **fields):
        return {
            "_id": aid,
            "client": client,
            "alarm_name": "Known",
            "severity": "low",
            **fields,
        }

    def test_validation_normalizes_dedupes_and_persists(self):
        settings = self.validate("  DP-TASPEN  \r\n dp–taspen\n\nClient B  ")
        self.assertEqual(settings["fast_poll_clients"], ["DP-TASPEN", "Client B"])
        app.cfg.save_settings(settings)
        self.assertEqual(
            app.cfg.load_settings()["fast_poll_clients"], ["DP-TASPEN", "Client B"]
        )

    def test_empty_or_omitted_list_disables_fast_poll(self):
        self.assertEqual(self.validate(" \n ")["fast_poll_clients"], [])
        settings = app.validate_start_settings(
            {"poll_interval_seconds": "30", "max_close_per_cycle": "10"},
            self.settings,
        )
        self.assertEqual(settings["fast_poll_clients"], [])

    def test_validation_rejects_unbounded_or_control_character_names(self):
        for value in (
            None,
            [],
            "x" * 121,
            "x" * 8001,
            "Client\x00A",
            "Client\tA",
            "Client\x1bA",
            "Client\u202eA",
            "Client\x85A",
            "\n".join(f"Client {i}" for i in range(51)),
        ):
            with self.subTest(value=repr(value)[:50]), self.assertRaises(ValueError):
                self.validate(value)

    def test_fast_pass_filters_before_rules_and_cap(self):
        alarms = [
            self.alarm("other", "DP-TASPEN-OTHER"),
            self.alarm("fast", " dp–taspen "),
        ]
        evaluate = self.stack.enter_context(
            patch.object(app.core, "evaluate_alarm", wraps=app.core.evaluate_alarm)
        )
        self.assertEqual(self.cycle(alarms, max_close_per_cycle=1), 1)
        self.assertEqual(
            [call.args[0]["_id"] for call in evaluate.call_args_list], ["fast"]
        )

    def test_regular_pass_still_includes_every_client(self):
        self.assertEqual(
            self.cycle(
                [self.alarm("a", "DP-TASPEN"), self.alarm("b", "OTHER")],
                fast_clients=None,
            ),
            2,
        )

    def test_explicit_empty_filter_cannot_widen_to_all_clients(self):
        self.assertEqual(self.cycle([self.alarm("a", "OTHER")], fast_clients=()), 0)

    def test_fast_pass_preserves_protection_whitelist_and_other_owner(self):
        alarms = [
            self.alarm("high", "DP-TASPEN", severity="high"),
            self.alarm("protected", "DP-TASPEN", agent_name="protected"),
            self.alarm("manual", "DP-TASPEN", alarm_name="Unknown"),
            self.alarm("owned", "DP-TASPEN", email="other"),
            self.alarm("valid", "DP-TASPEN"),
        ]
        self.assertEqual(self.cycle(alarms), 1)
        self.assertEqual(self.bot.stats["skipped"], 2)
        self.assertEqual(self.bot.stats["left"], 1)

    def test_fast_pass_reuses_delays_owner_check_and_audit(self):
        close = self.stack.enter_context(
            patch.object(app.core, "close_alarms", return_value={"fast"})
        )
        self.stack.enter_context(
            patch.object(app.core, "verify_disposition", return_value=({"fast"}, set()))
        )
        self.assertEqual(
            self.cycle(
                [self.alarm("other", "OTHER"), self.alarm("fast", "DP-TASPEN")],
                dry_run=False,
                action_delay_min_seconds=11,
                action_delay_max_seconds=23,
            ),
            1,
        )
        self.assertEqual(close.call_args.args[2], ["fast"])
        options = close.call_args.kwargs
        self.assertEqual(options["action_delay"], (11, 23))
        self.assertEqual(options["wait"], self.bot.stop_event.wait)
        self.assertEqual(options["should_stop"], self.bot.stop_event.is_set)
        fetch = self.stack.enter_context(
            patch.object(
                app.core,
                "fetch_all_open_alarms",
                return_value=[self.alarm("fast", "DP-TASPEN", email="analyst")],
            )
        )
        self.assertTrue(options["confirm_owner"]("fast"))
        self.assertTrue(options["confirm_owner"]("fast"))
        self.assertEqual(fetch.call_count, 2)
        self.assertIn('"alarm_id": "fast"', Path(app.cfg.AUDIT_PATH).read_text())
        self.assertNotIn('"alarm_id": "other"', Path(app.cfg.AUDIT_PATH).read_text())

    def test_fast_pass_keeps_pagination(self):
        self.stack.enter_context(
            patch.object(
                app.cfg,
                "load_whitelist",
                return_value=[
                    {"alarm_name_equals": "Known", "reason": "Approved"},
                ],
            )
        )
        self.stack.enter_context(patch.object(app.cfg, "load_protect", return_value=[]))
        self.stack.enter_context(patch.object(app.core, "_new_client"))
        pages = self.stack.enter_context(
            patch.object(
                app.core,
                "fetch_alarms_page",
                side_effect=[
                    {"data": [self.alarm("other", "OTHER")], "totalPages": 2},
                    {"data": [self.alarm("fast", "DP-TASPEN")]},
                ],
            )
        )
        result = app._run_one_cycle(
            self.bot, "cookie", "active", self.settings, fast_clients=("DP-TASPEN",)
        )
        self.assertEqual(result, 1)
        self.assertEqual(pages.call_count, 2)
        self.assertEqual(pages.call_args.kwargs["page"], 2)

    def test_fast_polls_between_regular_sweeps_without_moving_deadline(self):
        now = self.clock()
        calls = []

        def sweep(bot, cookie, settings, *, fast_clients=None):
            self.assertTrue(bot.fast_poll_active)
            calls.append((now[0], fast_clients))
            now[0] += 2

        self.stack.enter_context(patch.object(app, "_sweep_windows", side_effect=sweep))
        app._wait_next_cycle(self.bot, 0, 30, cookie="cookie", settings=self.settings)
        self.assertEqual([at for at, _ in calls], [5, 12, 19, 26])
        self.assertTrue(all(list(clients) == ["DP-TASPEN"] for _, clients in calls))
        self.assertEqual(now[0], 30)
        self.assertFalse(self.bot.fast_poll_active)
        self.assertEqual(self.bot.next_cycle_at, 0)

    def test_empty_list_uses_one_original_cooldown_wait(self):
        self.clock()
        sweep = self.stack.enter_context(patch.object(app, "_sweep_windows"))
        app._wait_next_cycle(
            self.bot,
            0,
            30,
            cookie="cookie",
            settings={**self.settings, "fast_poll_clients": []},
        )
        self.bot.stop_event.wait.assert_called_once_with(30)
        sweep.assert_not_called()

    def test_stop_interrupts_wait_before_fast_poll(self):
        self.clock()
        self.bot.stop_event.wait.side_effect = lambda seconds: (
            self.bot.stop_event.set() or True
        )
        sweep = self.stack.enter_context(patch.object(app, "_sweep_windows"))
        app._wait_next_cycle(self.bot, 0, 30, cookie="cookie", settings=self.settings)
        sweep.assert_not_called()
        self.assertFalse(self.bot.fast_poll_active)

    def test_slow_fast_scan_does_not_catch_up_or_overlap(self):
        now = self.clock()

        def slow(*args, **kwargs):
            now[0] += 40

        sweep = self.stack.enter_context(
            patch.object(app, "_sweep_windows", side_effect=slow)
        )
        app._wait_next_cycle(self.bot, 0, 30, cookie="cookie", settings=self.settings)
        self.assertEqual(sweep.call_count, 1)
        self.assertEqual(now[0], 45)

    def test_fast_auth_failure_propagates_and_clears_runtime_state(self):
        self.clock()
        self.stack.enter_context(
            patch.object(
                app, "_sweep_windows", side_effect=app.core.ArgusAuthError("Expired")
            )
        )
        with self.assertRaises(app.core.ArgusAuthError):
            app._wait_next_cycle(
                self.bot, 0, 30, cookie="cookie", settings=self.settings
            )
        self.assertFalse(self.bot.fast_poll_active)
        self.assertEqual(self.bot.next_cycle_at, 0)

    def test_fast_pass_preserves_active_before_grace_shared_budget(self):
        self.stack.enter_context(
            patch.object(
                app.cfg,
                "shift_windows",
                return_value=[
                    ("grace", "2026-12-22", "2026-12-23"),
                    ("active", "2026-12-23", "2026-12-23"),
                ],
            )
        )
        run = self.stack.enter_context(
            patch.object(app, "_run_one_cycle", return_value=6)
        )
        app._sweep_windows(
            self.bot,
            "cookie",
            {**self.settings, "max_close_per_cycle": 10},
            fast_clients=("DP-TASPEN",),
        )
        self.assertEqual(
            [call.args[2] for call in run.call_args_list], ["active", "grace"]
        )
        self.assertEqual(
            [call.kwargs["max_close"] for call in run.call_args_list], [10, 4]
        )
        self.assertTrue(
            all(
                call.kwargs["fast_clients"] == ("DP-TASPEN",)
                for call in run.call_args_list
            )
        )

    def test_worker_runs_regular_sweeps_and_fast_passes_on_separate_cadence(self):
        now = self.clock()
        calls = []
        self.stack.enter_context(patch.object(app.action_hash, "refresh"))
        self.stack.enter_context(
            patch.object(app.core, "fetch_all_open_alarms", return_value=[])
        )
        self.stack.enter_context(
            patch.object(
                app.cfg,
                "shift_windows",
                return_value=[
                    ("active", "2026-12-23", "2026-12-23"),
                ],
            )
        )

        def cycle(bot, cookie, shift, settings, *, fast_clients=None, **kwargs):
            calls.append((now[0], fast_clients))
            if now[0] >= 30:
                bot.stop_event.set()
            return 0

        self.stack.enter_context(patch.object(app, "_run_one_cycle", side_effect=cycle))
        app._bot_loop(
            self.bot, "cookie", {**self.settings, "poll_interval_seconds": 30}
        )
        self.assertEqual([at for at, _ in calls], [0, 5, 10, 15, 20, 25, 30])
        self.assertIsNone(calls[0][1])
        self.assertIsNone(calls[-1][1])
        self.assertTrue(
            all(list(clients) == ["DP-TASPEN"] for _, clients in calls[1:-1])
        )
        self.assertEqual(self.bot.stats["cycles"], 2)
        self.assertFalse(self.bot.running)

    def test_stale_action_retry_keeps_fast_scope_and_stops_on_auth(self):
        self.clock()
        self.bot.running = True
        self.stack.enter_context(patch.object(app.action_hash, "refresh"))
        self.stack.enter_context(
            patch.object(app.core, "fetch_all_open_alarms", return_value=[])
        )
        self.stack.enter_context(
            patch.object(
                app.cfg,
                "shift_windows",
                return_value=[
                    ("active", "2026-12-23", "2026-12-23"),
                ],
            )
        )
        run = self.stack.enter_context(
            patch.object(
                app,
                "_run_one_cycle",
                side_effect=[
                    0,
                    app.core.ArgusStaleAction("Changed"),
                    app.core.ArgusAuthError("Expired"),
                ],
            )
        )
        app._bot_loop(
            self.bot, "cookie", {**self.settings, "poll_interval_seconds": 30}
        )
        self.assertEqual(run.call_count, 3)
        self.assertNotIn("fast_clients", run.call_args_list[0].kwargs)
        self.assertTrue(
            all(
                call.kwargs["fast_clients"] == ["DP-TASPEN"]
                for call in run.call_args_list[1:]
            )
        )
        self.assertFalse(self.bot.running)
        self.assertFalse(self.bot.fast_poll_active)
        self.assertEqual(self.bot.next_cycle_at, 0)
        self.assertTrue(any("AUTH ERROR: Expired" in line for line in self.bot.logs))
        self.assertTrue(self.bot.logs[-1].endswith("Bot stopped."))

    def test_missing_client_never_matches_selected_client(self):
        self.assertEqual(
            self.cycle([self.alarm("missing", None), self.alarm("blank", "")]), 0
        )

    def test_start_api_persists_names_and_renders_escaped_text(self):
        self.bot.upstream_cookie = "offline-test-cookie"
        client = app.app.test_client()
        with client.session_transaction() as session:
            session.update(
                sid="fast-poll-test", username="analyst", csrf_token="offline-csrf"
            )
        self.stack.enter_context(
            patch.dict(app.RUNNING_BOTS, {"fast-poll-test": self.bot}, clear=True)
        )
        thread = self.stack.enter_context(patch.object(app.threading, "Thread"))
        response = client.post(
            "/start",
            data={
                "csrf_token": "offline-csrf",
                "poll_interval_seconds": "30",
                "max_close_per_cycle": "10",
                "fast_poll_clients": " DP-TASPEN \n dp–taspen\n</textarea><script>alert(1)</script>",
                "action_delay_min_seconds": "11",
                "action_delay_max_seconds": "23",
            },
        )
        self.assertEqual(response.status_code, 200)
        saved = app.cfg.load_settings()
        self.assertEqual(
            saved["fast_poll_clients"],
            ["DP-TASPEN", "</textarea><script>alert(1)</script>"],
        )
        self.assertEqual(saved["action_delay_min_seconds"], 11)
        self.assertEqual(saved["action_delay_max_seconds"], 23)
        self.assertTrue(saved["dry_run"])
        thread.return_value.start.assert_called_once()
        html = client.get("/").get_data(as_text=True)
        self.assertIn('id="fast_poll_clients"', html)
        self.assertNotIn("</textarea><script>alert(1)</script>", html)
        self.assertIn("&lt;/textarea&gt;&lt;script&gt;alert(1)&lt;/script&gt;", html)

    def test_invalid_names_do_not_save_or_start_worker(self):
        self.bot.upstream_cookie = "offline-test-cookie"
        client = app.app.test_client()
        with client.session_transaction() as session:
            session.update(
                sid="fast-poll-test", username="analyst", csrf_token="offline-csrf"
            )
        self.stack.enter_context(
            patch.dict(app.RUNNING_BOTS, {"fast-poll-test": self.bot}, clear=True)
        )
        thread = self.stack.enter_context(patch.object(app.threading, "Thread"))
        response = client.post(
            "/start",
            data={
                "csrf_token": "offline-csrf",
                "poll_interval_seconds": "30",
                "max_close_per_cycle": "10",
                "fast_poll_clients": "x" * 121,
            },
        )
        self.assertEqual(response.status_code, 400)
        self.assertFalse(Path(app.cfg.SETTINGS_PATH).exists())
        thread.assert_not_called()

    def test_runtime_status_uses_active_names_not_edited_defaults(self):
        self.bot.running = True
        self.bot.fast_poll_clients = ("DP-TASPEN",)
        self.bot.fast_poll_active = True
        app.cfg.save_settings({"fast_poll_clients": ["OTHER"]})
        snapshot = self.bot.snapshot()
        self.assertEqual(snapshot["fast_poll_clients"], ["DP-TASPEN"])
        self.assertTrue(snapshot["fast_poll_active"])
        self.bot.running = False
        self.bot.fast_poll_active = False
        self.assertEqual(self.bot.snapshot()["fast_poll_clients"], [])


if __name__ == "__main__":
    unittest.main()
