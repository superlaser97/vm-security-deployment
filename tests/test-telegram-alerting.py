#!/usr/bin/env python3
"""Offline checks for the optional Telegram/OpenSearch alerting setup."""
from __future__ import annotations

import importlib.util
import io
import json
import unittest
from unittest.mock import patch
from pathlib import Path

SCRIPT = Path(__file__).resolve().parents[1] / "wazuh-manager" / "setup-telegram-alerts.py"
SPEC = importlib.util.spec_from_file_location("telegram_alerting_setup", SCRIPT)
assert SPEC and SPEC.loader
MODULE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MODULE)


class TelegramAlertingConfigTests(unittest.TestCase):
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

    def test_monitor_targets_critical_wazuh_alerts(self) -> None:
        monitor = MODULE.build_monitor(MODULE.CHANNEL_ID, "-1001234567890")
        self.assertEqual(monitor["monitor_type"], "query_level_monitor")
        self.assertEqual(monitor["schedule"]["period"], {"interval": 1, "unit": "MINUTES"})
        search = monitor["inputs"][0]["search"]
        self.assertEqual(search["indices"], ["wazuh-alerts-*"])
        query = search["query"]
        self.assertEqual(
            query["query"]["bool"]["filter"][1]["range"]["rule.level"]["gte"],
            12,
        )
        self.assertEqual(
            monitor["triggers"][0]["condition"]["script"]["source"],
            "ctx.results[0].hits.total.value > 0",
        )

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

    def test_setup_values_are_read_from_environment(self) -> None:
        values = {
            "VMSEC_INDEXER_URL": "https://indexer.example:9200",
            "VMSEC_INDEXER_USERNAME": "admin",
            "VMSEC_INDEXER_PASSWORD": "visible-password",
            "VMSEC_INDEXER_CA": "/etc/wazuh-indexer/certs/root-ca.pem",
            "VMSEC_TELEGRAM_BOT_TOKEN": "123456:token-value",
            "VMSEC_TELEGRAM_CHAT_ID": "-1001234567890",
            "VMSEC_TELEGRAM_THREAD_ID": "456",
        }
        with patch.dict(MODULE.os.environ, values, clear=False):
            self.assertEqual(MODULE.setup_value("VMSEC_INDEXER_URL", "Indexer URL"),
                             "https://indexer.example:9200")
            self.assertEqual(MODULE.setup_value("VMSEC_INDEXER_PASSWORD", "Indexer password"),
                             "visible-password")
            self.assertEqual(MODULE.setup_value("VMSEC_TELEGRAM_THREAD_ID", "Thread ID"), "456")

    def test_setup_value_allows_optional_empty_value(self) -> None:
        with patch.dict(MODULE.os.environ, {"VMSEC_INDEXER_CA": ""}, clear=False):
            self.assertEqual(MODULE.setup_value("VMSEC_INDEXER_CA", "CA path", default=""), "")

    def test_setup_value_rejects_missing_required_value(self) -> None:
        with patch.dict(MODULE.os.environ, {}, clear=True):
            with self.assertRaisesRegex(MODULE.SetupError, "Missing Indexer URL"):
                MODULE.setup_value("VMSEC_INDEXER_URL", "Indexer URL")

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
