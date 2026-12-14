#!/usr/bin/env python3
"""Offline checks for the optional Telegram/OpenSearch alerting setup."""
from __future__ import annotations

import importlib.util
import io
import json
import unittest
from unittest.mock import Mock, patch
from pathlib import Path

SCRIPT = Path(__file__).resolve().parents[1] / "wazuh-manager" / "setup-telegram-alerts.py"
MANAGER_SETUP = Path(__file__).resolve().parents[1] / "wazuh-manager" / "setup.sh"
SPEC = importlib.util.spec_from_file_location("telegram_alerting_setup", SCRIPT)
assert SPEC and SPEC.loader
MODULE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MODULE)


class TelegramAlertingConfigTests(unittest.TestCase):
    def test_manager_setup_redirects_stdin_before_terminal_prompts(self) -> None:
        source = MANAGER_SETUP.read_text(encoding="utf-8")
        telegram_start = source.rfind('if [[ "$DO_TELEGRAM" == true ]]; then')
        self.assertGreaterEqual(telegram_start, 0)
        telegram_block = source[telegram_start:]
        self.assertIn("[[ -r /dev/tty ]]", telegram_block)
        self.assertIn("exec </dev/tty", telegram_block)
        self.assertIn(
            'prompt_tty INDEXER_URL "Wazuh Indexer HTTPS URL (DNS name/IP must match certificate SAN)" "https://127.0.0.1:9200"',
            telegram_block,
        )
        self.assertNotIn('"https://localhost:9200"', telegram_block)
        self.assertIn('IFS= read -r TELEGRAM_BOT_TOKEN', telegram_block)
        self.assertNotIn('IFS= read -r -s TELEGRAM_BOT_TOKEN', telegram_block)
        self.assertLess(
            telegram_block.index("exec </dev/tty"),
            telegram_block.index('prompt_tty INDEXER_URL'),
        )
        self.assertIn('python3 "$BASE_DIR/setup-telegram-alerts.py"', telegram_block)

    def test_missing_notification_channel_is_created_on_first_run(self) -> None:
        api = Mock()
        api.request.side_effect = [
            {"allowed_config_type_list": ["webhook"]},
            {"config_list": []},
            {"config_id": MODULE.CHANNEL_ID},
        ]

        result = MODULE._configure_channel(api, "123456:token-value")

        self.assertEqual(result, MODULE.CHANNEL_ID)
        self.assertEqual(api.request.call_count, 3)
        self.assertEqual(
            api.request.call_args_list[1].args[0],
            f"{MODULE.NOTIFICATIONS_ENDPOINT}/configs",
        )
        create_call = api.request.call_args_list[2]
        self.assertEqual(create_call.args[0], f"{MODULE.NOTIFICATIONS_ENDPOINT}/configs")
        self.assertEqual(create_call.kwargs["method"], "POST")
        self.assertEqual(create_call.kwargs["payload"]["config_id"], MODULE.CHANNEL_ID)
        self.assertEqual(
            create_call.kwargs["payload"]["config"],
            MODULE.build_channel_config("123456:token-value"),
        )

    def test_existing_notification_channel_is_left_unchanged(self) -> None:
        config = MODULE.build_channel_config("123456:token-value")
        api = Mock()
        api.request.side_effect = [
            {"allowed_config_type_list": ["webhook"]},
            {"config_list": [{"config_id": MODULE.CHANNEL_ID, "config": config}]},
        ]

        result = MODULE._configure_channel(api, "123456:token-value")

        self.assertEqual(result, MODULE.CHANNEL_ID)
        self.assertEqual(api.request.call_count, 2)
        self.assertEqual(api.request.call_args_list[1].args[0],
                         f"{MODULE.NOTIFICATIONS_ENDPOINT}/configs")

    def test_channel_config_is_a_webhook_destination(self) -> None:
        config = MODULE.build_channel_config("123456:token-value")
        self.assertEqual(config["config_type"], "webhook")
        self.assertTrue(config["is_enabled"])
        self.assertEqual(config["webhook"]["method"], "POST")
        self.assertEqual(
            config["webhook"]["header_params"]["Content-Type"],
            "application/json",
        )
        self.assertEqual(
            config["webhook"]["url"],
            "https://api.telegram.org/bot123456:token-value/sendMessage",
        )

    def test_monitor_includes_all_level_12_plus_and_specific_lower_level_detections(self) -> None:
        monitor = MODULE.build_monitor(MODULE.CHANNEL_ID, "-1001234567890")
        self.assertEqual(monitor["monitor_type"], "query_level_monitor")
        self.assertEqual(monitor["schedule"]["period"], {"interval": 1, "unit": "MINUTES"})
        search = monitor["inputs"][0]["search"]
        self.assertEqual(search["indices"], ["wazuh-alerts-*"])
        self.assertEqual(search["query"]["size"], 20)
        filters = search["query"]["query"]["bool"]["filter"]
        self.assertIn("range", filters[0])
        notification_filter = filters[1]
        self.assertEqual(notification_filter, MODULE.build_notification_filter())
        should = notification_filter["bool"]["should"]
        self.assertEqual(should[0]["range"]["rule.level"]["gte"], 12)
        serialized = json.dumps(notification_filter)
        for rule_id in ("100500", "110200", "110201", "62113", "62123", "62124"):
            self.assertIn(rule_id, serialized)
        self.assertIn("rule.level", serialized)
        self.assertIn("data.win.eventdata.categoryName", serialized)
        self.assertNotIn("data.win.system.message", serialized)
        self.assertEqual(
            monitor["triggers"][0]["condition"]["script"]["source"],
            "ctx.results[0].hits.total.value > 0",
        )
        message = json.loads(
            monitor["triggers"][0]["actions"][0]["message_template"]["source"]
        )["text"]
        self.assertIn("WAZUH SECURITY ALERT(S)", message)

    def test_any_rule_at_level_12_or_higher_is_covered_without_rule_allowlisting(self) -> None:
        query = MODULE.build_notification_filter()
        severity_clause = query["bool"]["should"][0]
        self.assertEqual(severity_clause, {"range": {"rule.level": {"gte": 12}}})
        # Built-in rule 40501 is intentionally not enumerated: severity covers it.
        self.assertNotIn('"40501"', json.dumps(query))

    def test_lower_level_specific_detections_remain_covered(self) -> None:
        query = MODULE.build_notification_filter()
        serialized = json.dumps(query)
        for rule_id in ("62113", "62123", "62124", "100500", "110200", "110201"):
            self.assertIn(rule_id, serialized)

    def test_windows_defender_rules_require_an_allowlisted_structured_category(self) -> None:
        detection_filter = MODULE.build_detection_specific_filter()
        windows_filter = detection_filter["bool"]["should"][1]
        self.assertEqual(
            windows_filter["bool"]["filter"][0]["terms"]["rule.id"],
            ["62113", "62123", "62124"],
        )
        self.assertEqual(
            windows_filter["bool"]["filter"][1]["terms"][
                "data.win.eventdata.categoryName"
            ],
            [
                "Virus",
                "Trojan",
                "Worm",
                "Backdoor",
                "Ransomware",
                "Rootkit",
                "Spyware",
                "Exploit",
                "Botnet",
            ],
        )
        serialized = json.dumps(windows_filter)
        self.assertNotIn("data.win.system.message", serialized)
        self.assertNotIn("Potentially unwanted software", serialized)
        self.assertNotIn('"PUA"', serialized)

    def test_monitor_uses_expected_notification_filter_for_idempotency(self) -> None:
        monitor = MODULE.build_monitor(MODULE.CHANNEL_ID, "-1001234567890")
        self.assertTrue(MODULE.monitor_has_current_notification_filter(monitor))

        stale_monitor = MODULE.build_monitor(MODULE.CHANNEL_ID, "-1001234567890")
        stale_monitor["inputs"][0]["search"]["query"]["query"]["bool"]["filter"][1] = {
            "range": {"rule.level": {"gte": 12}}
        }
        self.assertFalse(MODULE.monitor_has_current_notification_filter(stale_monitor))

    def test_monitor_builds_valid_telegram_json_and_topic(self) -> None:
        monitor = MODULE.build_monitor(MODULE.CHANNEL_ID, "-1001234567890", "456")
        action = monitor["triggers"][0]["actions"][0]
        payload = json.loads(action["message_template"]["source"])
        self.assertEqual(payload["chat_id"], "-1001234567890")
        self.assertEqual(payload["message_thread_id"], 456)
        self.assertIn("{{#ctx.results.0.hits.hits}}", payload["text"])
        self.assertIn("{{_source.agent.ip}}", payload["text"])
        self.assertIn("{{#_source.data.win.eventdata}}", payload["text"])
        self.assertIn("{{/_source.data.win.eventdata}}", payload["text"])
        for field in (
            "threatName",
            "categoryName",
            "severityName",
            "actionName",
            "errorDescription",
            "additionalActionsString",
            "path",
            "detectionTime",
        ):
            self.assertIn("{{#" + field + "}}", payload["text"])
            self.assertIn("{{/" + field + "}}", payload["text"])
        self.assertIn("Threat: {{threatName}}", payload["text"])
        self.assertIn("Action: {{actionName}}", payload["text"])
        self.assertIn("Path: {{path}}", payload["text"])
        self.assertEqual(action["destination_id"], MODULE.CHANNEL_ID)

    def test_monitor_can_target_general_chat_without_thread_id(self) -> None:
        monitor = MODULE.build_monitor(MODULE.CHANNEL_ID, "123456789")
        payload = json.loads(monitor["triggers"][0]["actions"][0]["message_template"]["source"])
        self.assertNotIn("message_thread_id", payload)

    def test_existing_monitor_must_match_chat_and_topic(self) -> None:
        monitor = MODULE.build_monitor(MODULE.CHANNEL_ID, "-1001234567890", "456")
        self.assertTrue(
            MODULE.monitor_matches_settings(
                monitor, MODULE.CHANNEL_ID, "-1001234567890", "456"
            )
        )
        self.assertFalse(
            MODULE.monitor_matches_settings(
                monitor, MODULE.CHANNEL_ID, "-1001234567890", "789"
            )
        )

    def test_existing_monitor_search_result_uses_nested_monitor_document(self) -> None:
        monitor = MODULE.build_monitor(MODULE.CHANNEL_ID, "-1001234567890", "456")
        hit = {
            "_id": "existing-monitor-id",
            "_seq_no": 7,
            "_primary_term": 2,
            "_source": {"monitor": monitor},
        }
        api = Mock()
        api.request.return_value = {"hits": {"hits": [hit]}}

        existing = MODULE.find_existing_monitor(
            api, MODULE.CHANNEL_ID, "-1001234567890", "456"
        )

        self.assertEqual(existing["id"], "existing-monitor-id")
        self.assertEqual(existing["seq_no"], 7)
        self.assertEqual(existing["primary_term"], 2)
        self.assertEqual(existing["source"]["name"], MODULE.MONITOR_NAME)

    def test_existing_monitor_is_updated_when_old_severity_filter_is_present(self) -> None:
        monitor = MODULE.build_monitor(MODULE.CHANNEL_ID, "-1001234567890", "456")
        monitor["inputs"][0]["search"]["query"]["query"]["bool"]["filter"][1] = {
            "range": {"rule.level": {"gte": 12}}
        }
        monitor["triggers"][0]["id"] = "existing-trigger-id"
        monitor["triggers"][0]["actions"][0]["id"] = "existing-action-id"
        existing = {
            "id": "existing-monitor-id",
            "seq_no": 9,
            "primary_term": 3,
            "source": monitor,
        }
        api = Mock()

        result = MODULE.configure_monitor(
            api,
            MODULE.CHANNEL_ID,
            "-1001234567890",
            "456",
            existing_monitor=existing,
        )

        self.assertEqual(result, "existing-monitor-id")
        api.request.assert_called_once()
        call = api.request.call_args
        self.assertEqual(
            call.args[0],
            f"{MODULE.MONITOR_ENDPOINT}/existing-monitor-id?if_seq_no=9&if_primary_term=3",
        )
        self.assertEqual(call.kwargs["method"], "PUT")
        payload = call.kwargs["payload"]
        self.assertEqual(
            payload["inputs"][0]["search"]["query"]["query"]["bool"]["filter"][1],
            MODULE.build_notification_filter(),
        )
        self.assertEqual(payload["triggers"][0]["id"], "existing-trigger-id")
        self.assertEqual(
            payload["triggers"][0]["actions"][0]["id"], "existing-action-id"
        )

    def test_existing_monitor_with_current_filter_is_not_rewritten(self) -> None:
        monitor = MODULE.build_monitor(MODULE.CHANNEL_ID, "-1001234567890", "456")
        existing = {
            "id": "existing-monitor-id",
            "seq_no": 9,
            "primary_term": 3,
            "source": monitor,
        }
        api = Mock()

        result = MODULE.configure_monitor(
            api,
            MODULE.CHANNEL_ID,
            "-1001234567890",
            "456",
            existing_monitor=existing,
        )

        self.assertEqual(result, "existing-monitor-id")
        api.request.assert_not_called()

    def test_prompt_reads_from_inherited_terminal_stdin(self) -> None:
        fake_stdin = io.StringIO("\n")
        fake_stdin.isatty = lambda: True
        fake_stdout = io.StringIO()
        with patch.object(MODULE.sys, "stdin", fake_stdin):
            with patch.object(MODULE.sys, "stdout", fake_stdout):
                self.assertEqual(
                    MODULE.tty_input("Wazuh Indexer HTTPS URL", "https://localhost:9200"),
                    "https://localhost:9200",
                )
        self.assertEqual(
            fake_stdout.getvalue(),
            "Wazuh Indexer HTTPS URL [https://localhost:9200]: ",
        )

    def test_prompt_rejects_missing_terminal_inheritance(self) -> None:
        fake_stdin = io.StringIO("")
        fake_stdin.isatty = lambda: False
        with patch.object(MODULE.sys, "stdin", fake_stdin):
            with self.assertRaisesRegex(MODULE.SetupError, "did not inherit the controlling terminal"):
                MODULE.tty_input("Wazuh Indexer HTTPS URL")

    def test_missing_ca_key_usage_error_is_detected_specifically(self) -> None:
        class LegacyCAError(Exception):
            verify_code = 92

        self.assertTrue(MODULE.is_missing_ca_key_usage_error(LegacyCAError()))
        self.assertFalse(MODULE.is_missing_ca_key_usage_error(OSError("connection refused")))

    def test_legacy_ca_compatibility_only_clears_strict_flag(self) -> None:
        context = MODULE.ssl.create_default_context()
        strict_flag = getattr(MODULE.ssl, "VERIFY_X509_STRICT", 0)
        self.assertTrue(strict_flag)
        context.verify_flags |= strict_flag
        original_verify_mode = context.verify_mode
        original_check_hostname = context.check_hostname

        self.assertTrue(MODULE.disable_x509_strict(context))
        self.assertFalse(context.verify_flags & strict_flag)
        self.assertEqual(context.verify_mode, original_verify_mode)
        self.assertEqual(context.check_hostname, original_check_hostname)
        self.assertTrue(context.check_hostname)
        self.assertEqual(context.verify_mode, MODULE.ssl.CERT_REQUIRED)


if __name__ == "__main__":
    unittest.main(verbosity=2)
