from __future__ import annotations

import json
import unittest
from unittest.mock import patch

import httpx

import argus_core as core


class CoreCleanupTests(unittest.TestCase):
    def test_pagination_reuses_supplied_client_and_exact_query_window(self):
        requests = []

        def handler(request):
            requests.append(request)
            page = json.loads(request.content)[0]["page"]
            return httpx.Response(
                200,
                text="1:"
                + json.dumps(
                    {
                        "data": [{"_id": page}],
                        "totalPages": 2,
                        "totalItems": 2,
                    }
                ),
            )

        with httpx.Client(transport=httpx.MockTransport(handler)) as client:
            rows = core.fetch_all_open_alarms(
                "https://upstream.test",
                "offline",
                "shift",
                page_size=7,
                date_from="2026-12-19",
                date_to="2026-12-20",
                client=client,
            )
            self.assertFalse(client.is_closed)
        self.assertEqual(rows, [{"_id": "1"}, {"_id": "2"}])
        for index, request in enumerate(requests, 1):
            payload = json.loads(request.content)[0]
            self.assertEqual(payload["page"], str(index))
            self.assertEqual(payload["size"], "7")
            self.assertEqual(payload["last_days"], "")
            self.assertEqual(payload["date_from"], "2026-12-19")
            self.assertEqual(payload["date_to"], "2026-12-20")
            self.assertEqual(payload["shift_time"], "shift")
            self.assertEqual(request.headers["next-action"], core.ACTION_FETCH)
            self.assertEqual(request.headers["cookie"], "offline")
            self.assertEqual(request.url.path, "/x-alarm")

    def test_fetch_rejects_non_object_response(self):
        with patch.object(core, "_call_server_action", return_value=[]):
            with self.assertRaisesRegex(core.ArgusError, "expected dict"):
                core.fetch_alarms_page(
                    None, "https://upstream.test", "offline", core.AlarmQuery("shift")
                )

    def test_new_action_ids_are_used_without_reimport(self):
        calls = []
        with (
            patch.object(core, "ACTION_TAKE", ["new-take"]),
            patch.object(
                core,
                "ACTION_CLOSE",
                "new-close",
            ),
            patch.object(
                core,
                "_call_server_action",
                side_effect=lambda *args: calls.append(args[3]),
            ),
        ):
            self.assertEqual(
                core.close_alarms(
                    "https://upstream.test",
                    "offline",
                    ["A"],
                    "reason",
                    confirm_owner=lambda _: True,
                ),
                {"A"},
            )
        self.assertEqual(
            [request.action for request in calls], ["new-take", "new-close"]
        )
        self.assertTrue(all(not request.retry_transient for request in calls))
        self.assertTrue(all(request.referer_path == core.ALARM_PATH for request in calls))
        self.assertEqual(
            [request.payload for request in calls],
            [["A"], [["A"], "False Positive", "reason"]],
        )

    def test_suppress_uses_detail_route_and_preserves_config_order(self):
        requests = []

        def handler(request):
            requests.append(request)
            return httpx.Response(200, text="1:null")

        client = httpx.Client(transport=httpx.MockTransport(handler))
        with patch.object(core, "_new_client", return_value=client):
            sent = core.suppress_alarms(
                "https://upstream.test",
                "offline",
                ["A"],
                "x" * 260,
                confirm_owner=lambda _: True,
                group_ids={"A": 1234},
            )
        self.assertEqual(sent, {"A"})
        take, suppress = requests
        for request in requests:
            self.assertEqual(request.method, "POST")
            self.assertEqual(str(request.url), "https://upstream.test/x-alarm/1234")
            self.assertEqual(request.headers["referer"], str(request.url))
        self.assertEqual(take.headers["next-action"], core.ACTION_TAKE[0])
        self.assertEqual(json.loads(take.content), ["A"])
        self.assertEqual(suppress.headers["next-action"], core.ACTION_CLOSE)
        payload = json.loads(suppress.content)
        self.assertEqual(payload[:3], [["A"], "Whitelist", "x" * 250])
        self.assertEqual(payload[3], core._build_suppress_config(["A"]))
        self.assertEqual(
            [row["track_by"] for row in payload[3]], ["src_ip", "dest_ip"]
        )
        self.assertTrue(
            all(
                row["isSelected"] is False and row["is_subnet"] is False
                for row in payload[3]
            )
        )

    def test_unavailable_mutation_is_sent_once(self):
        take = core.ACTION_TAKE[0]
        verdict = core.ACTION_CLOSE
        for rejected, expected in ((take, [take]), (verdict, [take, verdict])):
            actions = []
            logs = []

            def handler(request):
                action = request.headers["next-action"]
                actions.append(action)
                if action == rejected:
                    return httpx.Response(409, text="Server Action unavailable.")
                return httpx.Response(200, text="1:null")

            client = httpx.Client(transport=httpx.MockTransport(handler))
            with (
                self.subTest(rejected=rejected),
                patch.object(core, "_new_client", return_value=client),
            ):
                self.assertEqual(
                    core.close_alarms(
                        "https://upstream.test",
                        "offline",
                        ["A"],
                        "reason",
                        log=logs.append,
                        confirm_owner=lambda _: True,
                        group_ids={"A": "group-1"},
                    ),
                    set(),
                )
                self.assertEqual(actions, expected)
                self.assertIn(
                    "HTTP 409 from https://upstream.test/x-alarm/group-1", logs[-1]
                )

    def test_suppress_stop_after_take_blocks_verdict(self):
        stopped = False

        def take(*args):
            nonlocal stopped
            stopped = True

        with (
            patch.object(core, "_take_alarm", side_effect=take),
            patch.object(core, "_call_server_action") as call,
        ):
            self.assertEqual(
                core.suppress_alarms(
                    "https://upstream.test",
                    "offline",
                    ["A"],
                    "reason",
                    confirm_owner=lambda _: True,
                    should_stop=lambda: stopped,
                ),
                set(),
            )
        call.assert_not_called()

    def test_action_request_read_retry_but_mutation_timeout_never_retries(self):
        for retry in (True, False):
            calls = []

            def handler(request):
                calls.append(request)
                if len(calls) == 1:
                    raise httpx.ReadTimeout("offline timeout", request=request)
                return httpx.Response(200, text='1:{"ok":true}')

            with (
                self.subTest(retry=retry),
                httpx.Client(transport=httpx.MockTransport(handler)) as client,
                patch.object(core.time, "sleep"),
            ):
                action = core.ActionRequest("action", [], retry_transient=retry)
                if retry:
                    self.assertEqual(
                        core._call_server_action(
                            client, "https://upstream.test", "offline", action
                        ),
                        {"ok": True},
                    )
                    self.assertEqual(len(calls), 2)
                else:
                    with self.assertRaises(httpx.ReadTimeout):
                        core._call_server_action(
                            client, "https://upstream.test", "offline", action
                        )
                    self.assertEqual(len(calls), 1)

    def test_login_navigation_failure_is_logged_without_logging_credentials(self):
        def handler(request):
            if request.url.path == "/auth/login":
                raise httpx.ConnectError("fixture", request=request)
            if request.url.path == "/api/auth/csrf":
                return httpx.Response(200, json={"csrfToken": "csrf-fixture"})
            return httpx.Response(
                200,
                headers={
                    "set-cookie": "__Secure-next-auth.session-token=offline; Path=/; Secure"
                },
            )

        client = httpx.Client(transport=httpx.MockTransport(handler))
        with (
            patch.object(
                core,
                "_new_client",
                return_value=client,
            ),
            self.assertLogs("platform_http", level="WARNING") as logs,
        ):
            self.assertIn(
                "session-token=offline",
                core.login("https://upstream.test", "private-user", "private-password"),
            )
        self.assertNotIn("private-user", " ".join(logs.output))
        self.assertNotIn("private-password", " ".join(logs.output))


if __name__ == "__main__":
    unittest.main()
