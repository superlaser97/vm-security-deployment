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

    def test_monitor_targets_only_allowlisted_malware_detections(self) -> None:
        monitor = MODULE.build_monitor(MODULE.CHANNEL_ID, "-1001234567890")
        self.assertEqual(monitor["monitor_type"], "query_level_monitor")
        self.assertEqual(monitor["schedule"]["period"], {"interval": 1, "unit": "MINUTES"})
        search = monitor["inputs"][0]["search"]
        self.assertEqual(search["indices"], ["wazuh-alerts-*"])
        filters = search["query"]["query"]["bool"]["filter"]
        self.assertIn("range", filters[0])
        detection_filter = filters[1]
        self.assertEqual(detection_filter, MODULE.build_malware_detection_filter())

        serialized = json.dumps(detection_filter)
        for rule_id in ("100500", "110200", "110201", "62113", "62123"):
            self.assertIn(rule_id, serialized)
        self.assertNotIn("40101", serialized)
        self.assertNotIn("rule.level", serialized)
        self.assertIn("data.win.system.message", serialized)
        self.assertNotIn("Potentially unwanted", serialized)

        self.assertEqual(
            monitor["triggers"][0]["condition"]["script"]["source"],
            "ctx.results[0].hits.total.value > 0",
        )
        self.assertIn("WAZUH MALWARE DETECTION(S)", json.loads(
            monitor["triggers"][0]["actions"][0]["message_template"]["source"]
        )["text"])

    def test_windows_defender_filter_requires_a_malware_family_not_just_rule_62123(self) -> None:
        detection_filter = MODULE.build_malware_detection_filter()
        windows_filter = detection_filter["bool"]["should"][1]
        self.assertEqual(
            windows_filter["bool"]["filter"][0]["terms"]["rule.id"],
            ["62113", "62123"],
        )
        message_filter = windows_filter["bool"]["filter"][1]["bool"]
        self.assertEqual(message_filter["minimum_should_match"], 1)
        phrases = [
            item["match_phrase"]["data.win.system.message"]
            for item in message_filter["should"]
        ]
        self.assertIn("Name: Virus", phrases)
        self.assertIn("Category: Virus", phrases)
        self.assertNotIn("Name: PUA", phrases)
        self.assertNotIn("Category: Potentially unwanted software", phrases)

    def test_monitor_recognises_its_current_malware_filter(self) -> None:
        monitor = MODULE.build_monitor(MODULE.CHANNEL_ID, "-1001234567890")
        self.assertTrue(MODULE.monitor_has_current_malware_filter(monitor))
        old_monitor = MODULE.build_monitor(MODULE.CHANNEL_ID, "-1001234567890")
        old_monitor["inputs"][0]["search"]["query"]["query"]["bool"]["filter"][1] = {
            "range": {"rule.level": {"gte": 12}}
        }
        self.assertFalse(MODULE.monitor_has_current_malware_filter(old_monitor))

    def test_monitor_builds_valid_telegram_json_and_topic(self) -> None:
        monitor = MODULE.build_monitor(MODULE.CHANNEL_ID, "-1001234567890", "456")
        action = monitor["triggers"][0]["actions"][0]
        payload = json.loads(action["message_template"]["source"])
        self.assertEqual(payload["chat_id"], "-1001234567890")
        self.assertEqual(payload["message_thread_id"], 456)
        self.assertIn("{{#ctx.results.0.hits.hits}}", payload["text"])
        self.assertIn("{{_source.agent.ip}}", payload["text"])
        self.assertEqual(action["destination_id"], MODULE.CHANNEL_ID)

    def test_monitor_can_target_general_chat_without_thread_id(self) -> None:
        monitor = MODULE.build_monitor(MODULE.CHANNEL_ID, "123456789")
        payload = json.loads(monitor["triggers"][0]["actions"][0]["message_template"]["source"])
        self.assertNotIn("message_thread_id", payload)

    def test_existing_monitor_is_updated_with_malware_filter(self) -> None:
        desired = MODULE.build_monitor(MODULE.CHANNEL_ID, "-1001234567890", "456")
        current = MODULE.build_monitor(MODULE.CHANNEL_ID, "-1001234567890", "456")
        current["inputs"][0]["search"]["query"]["query"]["bool"]["filter"][1] = {
            "range": {"rule.level": {"gte": 12}}
        }
        current["triggers"][0]["id"] = "existing-trigger-id"
        current["triggers"][0]["actions"][0]["id"] = "existing-action-id"

        api = Mock()
        api.request.side_effect = [
            {"monitor": current},
            {"_id": "existing-monitor-id"},
        ]

        result = MODULE.configure_monitor(
            api,
            MODULE.CHANNEL_ID,
            "-1001234567890",
            "456",
            existing_monitor_id="existing-monitor-id",
        )

        self.assertEqual(result, "existing-monitor-id")
        self.assertEqual(api.request.call_count, 2)
        self.assertEqual(
            api.request.call_args_list[0].args[0],
            f"{MODULE.MONITOR_ENDPOINT}/existing-monitor-id",
        )
        update_call = api.request.call_args_list[1]
        self.assertEqual(
            update_call.args[0],
            f"{MODULE.MONITOR_ENDPOINT}/existing-monitor-id",
        )
        self.assertEqual(update_call.kwargs["method"], "PUT")
        self.assertEqual(
            update_call.kwargs["payload"]["inputs"][0]["search"]["query"]["query"]["bool"]["filter"][1],
            MODULE.build_malware_detection_filter(),
        )
        self.assertEqual(update_call.kwargs["payload"]["triggers"][0]["id"], "existing-trigger-id")
        self.assertEqual(
            update_call.kwargs["payload"]["triggers"][0]["actions"][0]["id"],
            "existing-action-id",
        )

    def test_existing_monitor_with_current_filter_is_not_rewritten(self) -> None:
        current = MODULE.build_monitor(MODULE.CHANNEL_ID, "-1001234567890", "456")
        api = Mock()
        api.request.return_value = {"monitor": current}

        result = MODULE.configure_monitor(
            api,
            MODULE.CHANNEL_ID,
            "-1001234567890",
            "456",
            existing_monitor_id="existing-monitor-id",
        )

        self.assertEqual(result, "existing-monitor-id")
        api.request.assert_called_once_with(
            f"{MODULE.MONITOR_ENDPOINT}/existing-monitor-id"
        )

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
        hit = {"_id": "existing-monitor-id", "_source": {"monitor": monitor}}
        source = hit["_source"].get("monitor", hit["_source"])
        self.assertEqual(source["name"], MODULE.MONITOR_NAME)
        self.assertTrue(
            MODULE.monitor_matches_settings(
                source, MODULE.CHANNEL_ID, "-1001234567890", "456"
            )
        )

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
