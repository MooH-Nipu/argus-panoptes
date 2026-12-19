from __future__ import annotations

import tempfile
import unittest
from contextlib import ExitStack
from pathlib import Path
from unittest.mock import patch

import app


class ProtectClientTests(unittest.TestCase):
    def setUp(self) -> None:
        self.stack = ExitStack()
        self.addCleanup(self.stack.close)
        directory = self.stack.enter_context(tempfile.TemporaryDirectory())
        for name, filename in (
            ("SETTINGS_PATH", "settings.yaml"),
            ("WHITELIST_PATH", "whitelist.yaml"),
            ("PROTECT_PATH", "protect_list.yaml"),
        ):
            self.stack.enter_context(
                patch.object(app.cfg, name, str(Path(directory) / filename))
            )
        self.stack.enter_context(patch.dict(app.RUNNING_BOTS, clear=True))
        self.client = app.app.test_client()
        self.client.get("/login")
        with self.client.session_transaction() as session:
            self.token = session["csrf_token"]
            session["username"] = "qa-analyst"
            bot = app.BotState()
            bot.upstream_cookie = "qa-offline-session"
            app.RUNNING_BOTS[session["sid"]] = bot

    def test_client_only_post_roundtrips_and_renders_without_changing_legacy_rule(
        self,
    ) -> None:
        legacy = {"severity_equals": "high", "reason": "Manual review"}
        app.cfg.save_protect([legacy])
        response = self.client.post(
            "/rules/protect/add",
            data={
                "csrf_token": self.token,
                "client_equals": " Tenant-A ",
                "reason": " Client review ",
            },
        )
        self.assertEqual(response.status_code, 302)
        self.assertEqual(
            app.cfg.load_protect(),
            [
                legacy,
                {"client_equals": "Tenant-A", "reason": "Client review"},
            ],
        )
        page = self.client.get("/rules")
        self.assertEqual(page.status_code, 200)
        self.assertIn(b'<label for="p-client_equals">client_equals</label>', page.data)
        self.assertIn(b'id="p-client_equals" name="client_equals"', page.data)
        self.assertIn(b"<em>client_equals</em> = <b>Tenant-A</b>", page.data)

    def test_update_preserves_client_condition(self) -> None:
        app.cfg.save_protect([{"alarm_name_equals": "Alarm A", "reason": "Old"}])
        rule = {"client_equals": "Tenant-B", "severity_equals": "low", "reason": "New"}
        app.cfg.update_protect_rule(0, rule)
        self.assertEqual(app.cfg.load_protect(), [rule])

    def test_empty_client_only_rule_is_rejected(self) -> None:
        for value in (None, "", "   "):
            with (
                self.subTest(value=value),
                self.assertRaisesRegex(ValueError, "matching field"),
            ):
                app.cfg.add_protect_rule({"client_equals": value, "reason": "Review"})
        self.assertEqual(app.cfg.load_protect(), [])

    def test_blank_reason_post_does_not_save_and_keeps_client_input(self) -> None:
        response = self.client.post(
            "/rules/protect/add",
            data={
                "csrf_token": self.token,
                "client_equals": "Tenant-A",
                "reason": " ",
            },
        )
        self.assertIn(b"Rule requires a", response.data)
        self.assertIn(b'id="p-client_equals"', response.data)
        self.assertEqual(app.cfg.load_protect(), [])

    def test_protect_post_still_requires_csrf_and_login(self) -> None:
        data = {"client_equals": "Tenant-A", "reason": "Review"}
        self.assertEqual(
            self.client.post("/rules/protect/add", data=data).status_code, 403
        )
        app.RUNNING_BOTS.clear()
        response = self.client.post(
            "/rules/protect/add",
            data={
                **data,
                "csrf_token": self.token,
            },
        )
        self.assertEqual(response.status_code, 302)
        self.assertTrue(response.location.endswith("/login"))
        self.assertEqual(app.cfg.load_protect(), [])

    def test_client_protection_is_exact_case_insensitive_and_precedes_whitelist(
        self,
    ) -> None:
        protect = [
            app.cfg._clean_rule(
                {"client_equals": " Tenant-A ", "reason": "Review"},
                app.cfg.PROTECT_FIELDS,
            )
        ]
        for disposition, fallback in (
            ("False Positive", "close"),
            ("Exclusion", "exclude"),
        ):
            whitelist = [{"alarm_name_equals": "Alarm A", "disposition": disposition}]
            for client in (
                "tenant-a",
                " TENANT-A ",
                "Tenant-A-extra",
                "Tenant",
                "",
                None,
            ):
                with self.subTest(disposition=disposition, client=client):
                    alarm = {
                        "alarm_name": "Alarm A",
                        "severity": "low",
                        "client": client,
                    }
                    expected = (
                        "skip" if client in ("tenant-a", " TENANT-A ") else fallback
                    )
                    self.assertEqual(
                        app.core.evaluate_alarm(alarm, whitelist, protect, False)[0],
                        expected,
                    )
            self.assertEqual(
                app.core.evaluate_alarm(
                    {"alarm_name": "Alarm A"},
                    whitelist,
                    protect,
                    False,
                )[0],
                fallback,
            )

    def test_client_and_other_conditions_must_all_match(self) -> None:
        rule = app.cfg._clean_rule(
            {
                "client_equals": "Tenant-A",
                "severity_equals": "low",
                "alarm_name_contains": "Alarm",
                "reason": "Review",
            },
            app.cfg.PROTECT_FIELDS,
        )
        for client, severity, name, expected in (
            ("Tenant-A", "low", "Alarm A", "skip"),
            ("Tenant-B", "low", "Alarm A", "leave"),
            ("Tenant-A", "medium", "Alarm A", "leave"),
            ("Tenant-A", "low", "Other", "leave"),
        ):
            with self.subTest(client=client, severity=severity, name=name):
                self.assertEqual(
                    app.core.evaluate_alarm(
                        {"client": client, "severity": severity, "alarm_name": name},
                        [],
                        [rule],
                        False,
                    )[0],
                    expected,
                )

    def test_live_cycle_never_submits_protected_client_for_take_or_close(self) -> None:
        app.cfg.add_protect_rule({"client_equals": "Tenant-A", "reason": "Review"})
        for disposition in ("False Positive", "Exclusion"):
            app.cfg.save_whitelist(
                [
                    {
                        "alarm_name_equals": "Alarm A",
                        "disposition": disposition,
                        "reason": "Benign",
                    }
                ]
            )
            bot = app.BotState()
            bot.username = "qa-analyst"
            alarms = [
                {"_id": "protected", "alarm_name": "Alarm A", "client": "tenant-a"},
                {"_id": "allowed", "alarm_name": "Alarm A", "client": "Tenant-B"},
            ]
            with (
                self.subTest(disposition=disposition),
                patch.object(
                    app.core,
                    "fetch_all_open_alarms",
                    return_value=alarms,
                ),
                patch.object(
                    app.core, "close_alarms", return_value={"allowed"}
                ) as close,
                patch.object(
                    app.core,
                    "verify_disposition",
                    return_value=({"allowed"}, set()),
                ),
                patch.object(app.cfg, "append_audit"),
            ):
                consumed = app._run_one_cycle(
                    bot,
                    "qa-offline-session",
                    app.cfg.SHIFT_OPTIONS[0],
                    {
                        **app.cfg.DEFAULT_SETTINGS,
                        "page_size": 100,
                        "protect_high_severity": False,
                        "max_close_per_cycle": 10,
                        "dry_run": False,
                    },
                )
            close.assert_called_once()
            self.assertEqual(close.call_args.args[2], ["allowed"])
            self.assertEqual(bot.stats["skipped"], 1)
            self.assertEqual(consumed, 1)

    def test_blank_client_keeps_existing_severity_rule_behavior(self) -> None:
        app.cfg.add_protect_rule(
            {
                "client_equals": " ",
                "severity_equals": "high",
                "reason": "Review",
            }
        )
        rules = app.cfg.load_protect()
        self.assertEqual(rules, [{"severity_equals": "high", "reason": "Review"}])
        self.assertEqual(
            app.core.evaluate_alarm({"severity": "high"}, [], rules, False)[0], "skip"
        )


if __name__ == "__main__":
    unittest.main()
