#!/usr/bin/env python3
"""Provision OpenSearch Notifications + Alerting for Wazuh critical alerts."""
from __future__ import annotations

import base64
import json
import os
import re
import ssl
import sys
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any

CHANNEL_ID = "vm-security-telegram"
CHANNEL_NAME = "VM Security Telegram"
MONITOR_NAME = "VM Security Telegram Critical Alerts"
# Telegram includes every level-12+ alert plus selected lower-level detections.
# High-severity events are not restricted to a rule-ID allowlist.
LINUX_MALWARE_RULE_IDS = ("100500", "110200", "110201")
# 62124 is Defender Event ID 1117: remediation/action taken after detection.
# Defender categoryName is a keyword field in the Wazuh Indexer, so filter it
# with exact terms rather than matching phrases inside the raw event message.
WINDOWS_DEFENDER_DETECTION_RULE_IDS = ("62113", "62123", "62124")
WINDOWS_DEFENDER_MALWARE_CATEGORIES = (
    "Virus",
    "Trojan",
    "Worm",
    "Backdoor",
    "Ransomware",
    "Rootkit",
    "Spyware",
    "Exploit",
    "Botnet",
)
MONITOR_ENDPOINT = "/_plugins/_alerting/monitors"
ALERTING_BOOTSTRAP_MONITOR_NAME = "vm-security-deployment Alerting Index Bootstrap (temporary)"
NOTIFICATIONS_ENDPOINT = "/_plugins/_notifications"


class SetupError(RuntimeError):
    pass


class LegacyCACompatibilityRequired(SetupError):
    """Raised when OpenSSL strict mode rejects a trusted legacy CA certificate."""


def disable_x509_strict(context: ssl.SSLContext) -> bool:
    """Disable only OpenSSL's RFC 5280 strict checks for a user-approved legacy CA.

    Certificate verification and hostname checking remain enabled. This does not
    make an untrusted certificate trusted and must only be used after the operator
    explicitly approves the compatibility warning.
    """
    strict_flag = getattr(ssl, "VERIFY_X509_STRICT", 0)
    if not strict_flag or not (context.verify_flags & strict_flag):
        return False
    context.verify_flags &= ~strict_flag
    return True


def is_missing_ca_key_usage_error(exc: BaseException) -> bool:
    """Match only OpenSSL's specific missing-CA-keyUsage verification failure."""
    reason = getattr(exc, "reason", exc)
    message = str(reason)
    verify_code = getattr(reason, "verify_code", None)
    return (
        verify_code == 92
        or "CA cert does not include key usage extension" in message
    )


def build_channel_config(bot_token: str) -> dict[str, Any]:
    """Return the OpenSearch Notifications webhook configuration."""
    return {
        "name": CHANNEL_NAME,
        "description": "Telegram destination managed by vm-security-deployment.",
        "config_type": "webhook",
        "is_enabled": True,
        "webhook": {
            "url": f"https://api.telegram.org/bot{bot_token}/sendMessage",
            "header_params": {"Content-Type": "application/json"},
            "method": "POST",
        },
    }


def build_detection_specific_filter() -> dict[str, Any]:
    """Allow selected lower-severity detections alongside the severity threshold.

    Linux: ClamAV and high/critical YARA findings. Windows: Defender detections
    with an allowlisted structured categoryName; PUA-only categories are excluded.
    """
    windows_defender_filter = {
        "bool": {
            "filter": [
                {"terms": {"rule.id": list(WINDOWS_DEFENDER_DETECTION_RULE_IDS)}},
                {
                    "terms": {
                        "data.win.eventdata.categoryName": list(
                            WINDOWS_DEFENDER_MALWARE_CATEGORIES
                        )
                    }
                },
            ]
        }
    }

    return {
        "bool": {
            "should": [
                {"terms": {"rule.id": list(LINUX_MALWARE_RULE_IDS)}},
                windows_defender_filter,
            ],
            "minimum_should_match": 1,
        }
    }


def build_notification_filter() -> dict[str, Any]:
    """Notify on every level-12+ alert OR a selected detection below level 12."""
    return {
        "bool": {
            "should": [
                {"range": {"rule.level": {"gte": 12}}},
                build_detection_specific_filter(),
            ],
            "minimum_should_match": 1,
        }
    }


def build_monitor(channel_id: str, chat_id: str, thread_id: str = "") -> dict[str, Any]:
    """Build a monitor for high-severity alerts and selected lower-level detections."""
    message_text = (
        "🚨 WAZUH SECURITY ALERT(S)\n"
        "The following security alert(s) were recorded "
        "in the last minute:\n\n"
        "{{#ctx.results.0.hits.hits}}"
        "Agent: {{_source.agent.name}}\n"
        "IP: {{_source.agent.ip}}\n"
        "Rule: {{_source.rule.id}} | Level: {{_source.rule.level}}\n"
        "Description: {{_source.rule.description}}\n"
        "Time: {{_source.timestamp}}\n"
        "{{#_source.data.win.eventdata}}"
        "{{#threatName}}Threat: {{threatName}}\n{{/threatName}}"
        "{{#categoryName}}Category: {{categoryName}}\n{{/categoryName}}"
        "{{#severityName}}Severity: {{severityName}}\n{{/severityName}}"
        "{{#actionName}}Action: {{actionName}}\n{{/actionName}}"
        "{{#errorDescription}}Result: {{errorDescription}}\n{{/errorDescription}}"
        "{{#additionalActionsString}}Additional actions: {{additionalActionsString}}\n{{/additionalActionsString}}"
        "{{#path}}Path: {{path}}\n{{/path}}"
        "{{#detectionTime}}Detection time: {{detectionTime}}\n{{/detectionTime}}"
        "{{/_source.data.win.eventdata}}"
        "\n"
        "{{/ctx.results.0.hits.hits}}"
    )
    telegram_payload: dict[str, Any] = {
        "chat_id": chat_id,
        "text": message_text,
    }
    if thread_id:
        telegram_payload["message_thread_id"] = int(thread_id)

    return {
        "type": "monitor",
        "name": MONITOR_NAME,
        "monitor_type": "query_level_monitor",
        "enabled": True,
        "schedule": {
            "period": {
                "interval": 1,
                "unit": "MINUTES",
            }
        },
        "inputs": [
            {
                "search": {
                    "indices": ["wazuh-alerts-*"],
                    "query": {
                        "size": 20,
                        "sort": [{"timestamp": {"order": "desc"}}],
                        "query": {
                            "bool": {
                                "filter": [
                                    {
                                        "range": {
                                            "timestamp": {
                                                "gte": "{{period_end}}||-1m",
                                                "lte": "{{period_end}}",
                                                "format": "epoch_millis",
                                            }
                                        }
                                    },
                                    build_notification_filter(),
                                ]
                            }
                        },
                    },
                }
            }
        ],
        "triggers": [
            {
                "name": "High-severity or selected security detection",
                "severity": "1",
                "condition": {
                    "script": {
                        "source": "ctx.results[0].hits.total.value > 0",
                        "lang": "painless",
                    }
                },
                "actions": [
                    {
                        "name": "Send security alert to Telegram",
                        "destination_id": channel_id,
                        "message_template": {
                            "source": json.dumps(telegram_payload, ensure_ascii=False),
                            "lang": "mustache",
                        },
                        "throttle_enabled": True,
                        "throttle": {"value": 1, "unit": "MINUTES"},
                    }
                ],
            }
        ],
    }


def tty_input(prompt: str, default: str = "") -> str:
    """Prompt only for the exceptional legacy-CA compatibility decision."""
    prompt_text = prompt
    if default:
        prompt_text += f" [{default}]"
    prompt_text += ": "
    if not sys.stdin.isatty():
        raise SetupError(
            "Telegram setup did not inherit the controlling terminal. "
            "Run the Manager installer from an interactive SSH session with a PTY."
        )
    try:
        value = input(prompt_text)
    except EOFError as exc:
        raise SetupError(
            "No input was received from the terminal. Run the Manager installer "
            "from an interactive SSH session with a PTY."
        ) from exc
    return value or default


def setup_value(name: str, label: str, default: str | None = None) -> str:
    """Read a value collected by the Bash wrapper; never prompt from Python."""
    if name not in os.environ:
        raise SetupError(
            f"Missing {label}. Run this helper through wazuh-manager/setup.sh."
        )
    value = os.environ[name].strip()
    if not value and default is None:
        raise SetupError(f"{label} cannot be empty.")
    return value if value else (default or "")

def build_ssl_context(ca_path: str) -> ssl.SSLContext:
    if ca_path:
        path = Path(ca_path).expanduser()
        if not path.is_file():
            raise SetupError(f"CA certificate does not exist: {path}")
        return ssl.create_default_context(cafile=str(path))
    return ssl.create_default_context()


def request_json(
    url: str,
    method: str = "GET",
    payload: dict[str, Any] | None = None,
    headers: dict[str, str] | None = None,
    context: ssl.SSLContext | None = None,
    timeout: int = 20,
    display_url: str | None = None,
) -> dict[str, Any]:
    request_headers = {"Accept": "application/json"}
    request_headers.update(headers or {})
    data = None
    if payload is not None:
        data = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        request_headers["Content-Type"] = "application/json"
    request = urllib.request.Request(
        url, data=data, headers=request_headers, method=method
    )
    safe_url = display_url or url
    try:
        with urllib.request.urlopen(request, context=context, timeout=timeout) as response:
            body = response.read().decode("utf-8")
    except urllib.error.HTTPError as exc:
        detail = exc.read().decode("utf-8", errors="replace")
        raise SetupError(f"HTTP {exc.code} from {safe_url}: {detail[:1200]}") from exc
    except (urllib.error.URLError, TimeoutError, ssl.SSLError) as exc:
        if is_missing_ca_key_usage_error(exc):
            raise LegacyCACompatibilityRequired(
                "OpenSSL strict X.509 validation rejected the supplied CA because "
                "it does not contain a keyUsage extension allowing certificate signing."
            ) from exc
        raise SetupError(f"Could not reach {safe_url}: {exc}") from exc
    if not body:
        return {}
    try:
        return json.loads(body)
    except json.JSONDecodeError as exc:
        raise SetupError(f"Endpoint returned non-JSON content: {safe_url}") from exc


class OpenSearchAPI:
    def __init__(
        self,
        base_url: str,
        username: str,
        password: str,
        context: ssl.SSLContext,
    ) -> None:
        parsed = urllib.parse.urlparse(base_url)
        if parsed.scheme != "https" or not parsed.netloc:
            raise SetupError(
                "Indexer URL must be an HTTPS URL, for example https://localhost:9200."
            )
        if parsed.username or parsed.password:
            raise SetupError("Do not put credentials in the Indexer URL.")
        self.base_url = base_url.rstrip("/")
        self.context = context
        raw_auth = f"{username}:{password}".encode("utf-8")
        self.auth_header = "Basic " + base64.b64encode(raw_auth).decode("ascii")

    def request(
        self,
        path: str,
        method: str = "GET",
        payload: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        return request_json(
            self.base_url + path,
            method=method,
            payload=payload,
            headers={"Authorization": self.auth_header},
            context=self.context,
        )


def send_telegram_test(bot_token: str, chat_id: str, thread_id: str) -> None:
    payload: dict[str, Any] = {
        "chat_id": chat_id,
        "text": "VM Security Deployment: Telegram alert delivery test successful.",
        "disable_web_page_preview": True,
    }
    if thread_id:
        payload["message_thread_id"] = int(thread_id)
    # Do not include the API URL in error messages: the bot token is part of that URL.
    response = request_json(
        f"https://api.telegram.org/bot{bot_token}/sendMessage",
        method="POST",
        payload=payload,
        context=ssl.create_default_context(),
        display_url="Telegram Bot API",
    )
    if response.get("ok") is not True:
        description = str(response.get("description", "Unknown Telegram API error"))
        raise SetupError(f"Telegram rejected the test message: {description}")


def configure_channel(api: OpenSearchAPI, bot_token: str) -> str:
    try:
        return _configure_channel(api, bot_token)
    except SetupError as exc:
        # The Indexer could echo submitted webhook data in an error response.
        raise SetupError(str(exc).replace(bot_token, "[REDACTED]")) from exc


def _configure_channel(api: OpenSearchAPI, bot_token: str) -> str:
    features = api.request(f"{NOTIFICATIONS_ENDPOINT}/features")
    allowed = features.get("allowed_config_type_list", [])
    if "webhook" not in allowed:
        raise SetupError(
            "The Indexer Notifications plugin does not report webhook support."
        )

    endpoint = f"{NOTIFICATIONS_ENDPOINT}/configs"
    # List configurations and filter locally. On some supported Indexer
    # versions, GET /configs?config_id=<missing-id> returns HTTP 404 instead
    # of an empty config_list, which is normal on first-time installation.
    existing = api.request(endpoint)
    config = build_channel_config(bot_token)
    configs = existing.get("config_list", [])
    existing_channel = next(
        (item for item in configs if item.get("config_id") == CHANNEL_ID), None
    )
    if existing_channel:
        if existing_channel.get("config") != config:
            api.request(
                f"{endpoint}/{CHANNEL_ID}",
                method="PUT",
                payload={"config": config},
            )
            print("Updated the existing managed Telegram notification channel.")
        else:
            print("The managed Telegram notification channel is already current.")
    else:
        api.request(
            endpoint,
            method="POST",
            payload={"config_id": CHANNEL_ID, "config": config},
        )
        print("Created the Telegram notification channel.")
    return CHANNEL_ID


def monitor_matches_settings(
    monitor_source: dict[str, Any], channel_id: str, chat_id: str, thread_id: str
) -> bool:
    """Return whether the existing monitor points to the configured chat/topic."""
    for trigger in monitor_source.get("triggers", []):
        for action in trigger.get("actions", []):
            if action.get("destination_id") != channel_id:
                continue
            template = action.get("message_template", {}).get("source", "")
            try:
                payload = json.loads(template)
            except (TypeError, json.JSONDecodeError):
                return False
            if str(payload.get("chat_id", "")) != chat_id:
                return False
            return str(payload.get("message_thread_id", "")) == (thread_id or "")
    return False


def _normalise_query_defaults(value: Any) -> Any:
    """Strip OpenSearch-added defaults before comparing a stored query."""
    if isinstance(value, dict):
        return {
            key: _normalise_query_defaults(item)
            for key, item in value.items()
            if key not in {"boost", "adjust_pure_negative"}
        }
    if isinstance(value, list):
        return [_normalise_query_defaults(item) for item in value]
    return value


def monitor_has_current_notification_filter(monitor_source: dict[str, Any]) -> bool:
    """Return whether an existing monitor contains the current notification filter."""
    try:
        filters = (
            monitor_source["inputs"][0]["search"]["query"]["query"]["bool"]["filter"]
        )
    except (KeyError, IndexError, TypeError):
        return False
    if isinstance(filters, dict):
        filters = [filters]

    expected = _normalise_query_defaults(build_notification_filter())
    return any(
        isinstance(item, dict) and _normalise_query_defaults(item) == expected
        for item in filters
    )


def build_alerting_bootstrap_monitor() -> dict[str, Any]:
    """Build a harmless monitor that initialises the Alerting config index."""
    return {
        "type": "monitor",
        "name": ALERTING_BOOTSTRAP_MONITOR_NAME,
        "monitor_type": "query_level_monitor",
        "enabled": True,
        "schedule": {
            "period": {
                "interval": 5,
                "unit": "MINUTES",
            }
        },
        "inputs": [
            {
                "search": {
                    "indices": ["wazuh-alerts-*"],
                    "query": {
                        "size": 0,
                        "query": {"match_none": {}},
                    },
                }
            }
        ],
        "triggers": [
            {
                "name": "No-op trigger",
                "severity": "1",
                "condition": {
                    "script": {
                        "source": "return false;",
                        "lang": "painless",
                    }
                },
                "actions": [],
            }
        ],
    }


def is_missing_alerting_config_index_error(exc: SetupError) -> bool:
    """Match only the Alerting plugin's missing configuration-index response."""
    message = str(exc)
    return (
        "HTTP 404" in message
        and ".opendistro-alerting-config" in message
        and (
            "IndexNotFoundException" in message
            or "Configured indices are not found" in message
        )
    )


def cleanup_stale_alerting_bootstrap_monitors(api: OpenSearchAPI) -> None:
    """Remove an initializer monitor left behind by an interrupted prior run."""
    result = api.request(
        f"{MONITOR_ENDPOINT}/_search",
        method="POST",
        payload={
            "size": 100,
            "query": {"match": {"monitor.name": ALERTING_BOOTSTRAP_MONITOR_NAME}},
        },
    )
    hits = result.get("hits", {}).get("hits", [])
    for hit in hits:
        document = hit.get("_source", {})
        source = document.get("monitor", document)
        if source.get("name") != ALERTING_BOOTSTRAP_MONITOR_NAME:
            continue
        monitor_id = str(hit.get("_id", ""))
        if not monitor_id:
            raise SetupError(
                "Found a stale Alerting bootstrap monitor but OpenSearch did not "
                "return its monitor ID; remove it from Alerting > Monitors manually."
            )
        api.request(
            f"{MONITOR_ENDPOINT}/{urllib.parse.quote(monitor_id, safe='')}",
            method="DELETE",
        )
        print(f"Removed stale temporary Alerting bootstrap monitor (ID: {monitor_id}).")


def ensure_alerting_config_index(api: OpenSearchAPI) -> None:
    """Verify Alerting and initialise its system index when it is missing.

    OpenSearch creates .opendistro-alerting-config when the first monitor is
    registered. On a fresh Wazuh Indexer, the monitor search can therefore
    return a 404 until a monitor has been created once. The temporary monitor
    below has a match_none query, an always-false trigger and no actions.
    """
    search_path = f"{MONITOR_ENDPOINT}/_search"
    search_payload = {"size": 0, "query": {"match_none": {}}}

    try:
        api.request(search_path, method="POST", payload=search_payload)
    except SetupError as exc:
        if not is_missing_alerting_config_index_error(exc):
            raise

        print(
            "OpenSearch Alerting configuration index is missing; "
            "initialising it with a temporary no-op monitor."
        )
        created = api.request(
            MONITOR_ENDPOINT,
            method="POST",
            payload=build_alerting_bootstrap_monitor(),
        )
        monitor_id = str(created.get("_id", ""))
        if not monitor_id:
            raise SetupError(
                "OpenSearch accepted the temporary Alerting bootstrap monitor "
                "but did not return its ID. Check Alerting > Monitors and remove "
                f"'{ALERTING_BOOTSTRAP_MONITOR_NAME}' if it was created."
            )

        try:
            api.request(
                f"{MONITOR_ENDPOINT}/{urllib.parse.quote(monitor_id, safe='')}",
                method="DELETE",
            )
        except SetupError as cleanup_error:
            raise SetupError(
                "The Alerting configuration index was initialised, but the "
                "temporary no-op monitor could not be removed. Remove the monitor "
                f"'{ALERTING_BOOTSTRAP_MONITOR_NAME}' (ID: {monitor_id}) from "
                "Alerting > Monitors before rerunning."
            ) from cleanup_error

        # Verify that the index is now available before continuing.
        api.request(search_path, method="POST", payload=search_payload)
        print("Initialised the Alerting configuration index and removed the temporary monitor.")
    else:
        # Recover cleanly if a previous run was interrupted after creating its probe.
        cleanup_stale_alerting_bootstrap_monitors(api)

    print("OpenSearch Alerting plugin is available.")


def find_existing_monitor(
    api: OpenSearchAPI, channel_id: str, chat_id: str, thread_id: str
) -> dict[str, Any] | None:
    search_result = api.request(
        f"{MONITOR_ENDPOINT}/_search",
        method="POST",
        payload={
            "size": 100,
            "query": {"match": {"monitor.name": MONITOR_NAME}},
        },
    )
    hits = search_result.get("hits", {}).get("hits", [])
    exact_hits = []
    for hit in hits:
        document = hit.get("_source", {})
        # OpenSearch stores monitor fields either directly in _source or under
        # a nested "monitor" object depending on the plugin/indexer version.
        source = document.get("monitor", document)
        if source.get("name") == MONITOR_NAME:
            exact_hits.append((hit, source))
    if not exact_hits:
        return None

    hit, source = exact_hits[0]
    if not monitor_matches_settings(source, channel_id, chat_id, thread_id):
        raise SetupError(
            f"A monitor named '{MONITOR_NAME}' already exists with a different "
            "notification destination or chat/topic. Review it in OpenSearch "
            "Alerting before rerunning; it was not modified."
        )
    monitor_id = str(hit.get("_id", ""))
    if not monitor_id:
        raise SetupError(
            f"OpenSearch found '{MONITOR_NAME}' but did not return its monitor ID."
        )
    return {
        "id": monitor_id,
        "seq_no": hit.get("_seq_no"),
        "primary_term": hit.get("_primary_term"),
        "source": source,
    }


def configure_monitor(
    api: OpenSearchAPI,
    channel_id: str,
    chat_id: str,
    thread_id: str,
    existing_monitor: dict[str, Any] | None = None,
) -> str:
    expected_monitor = build_monitor(channel_id, chat_id, thread_id)
    if existing_monitor:
        monitor_id = str(existing_monitor["id"])
        current_source = existing_monitor["source"]
        if monitor_has_current_notification_filter(current_source):
            print(
                "The managed Telegram monitor already uses the current notification filter "
                "and these Telegram settings; leaving it unchanged."
            )
            return monitor_id

        # Preserve OpenSearch-generated IDs and state metadata when replacing
        # the managed monitor's previous notification query with the current coverage filter.
        update_payload = expected_monitor
        update_payload["enabled"] = current_source.get("enabled", True)
        for key in ("enabled_time", "schema_version", "user", "rbac_roles"):
            if key in current_source:
                update_payload[key] = current_source[key]

        old_triggers = current_source.get("triggers", [])
        if old_triggers and update_payload.get("triggers"):
            old_trigger = old_triggers[0]
            new_trigger = update_payload["triggers"][0]
            if old_trigger.get("id"):
                new_trigger["id"] = old_trigger["id"]
            old_actions = old_trigger.get("actions", [])
            new_actions = new_trigger.get("actions", [])
            if old_actions and new_actions and old_actions[0].get("id"):
                new_actions[0]["id"] = old_actions[0]["id"]

        update_path = f"{MONITOR_ENDPOINT}/{monitor_id}"
        seq_no = existing_monitor.get("seq_no")
        primary_term = existing_monitor.get("primary_term")
        if seq_no is not None and primary_term is not None:
            update_path += f"?if_seq_no={seq_no}&if_primary_term={primary_term}"
        api.request(update_path, method="PUT", payload=update_payload)
        print(
            "Updated the existing Telegram monitor with severity-based and "
            "detection-specific notification coverage."
        )
        return monitor_id

    result = api.request(
        MONITOR_ENDPOINT,
        method="POST",
        payload=expected_monitor,
    )
    monitor_id = result.get("_id")
    if not monitor_id:
        raise SetupError(f"OpenSearch did not return a monitor ID: {result}")
    print(f"Created the malware-detection monitor (ID: {monitor_id}).")
    return str(monitor_id)



def main() -> int:
    try:
        print("\nTelegram notification setup")
        print("This creates an OpenSearch webhook channel and a 1-minute security-alert monitor.")
        print("The monitor notifies on all Wazuh level-12+ alerts and selected lower-level detections.\n")

        # All ordinary inputs are collected by Bash from /dev/tty before
        # Python starts. This avoids Python stdin/getpass differences between
        # direct terminals, SSH PTYs and the curl | sudo bash bootstrap.
        indexer_url = setup_value("VMSEC_INDEXER_URL", "Wazuh Indexer HTTPS URL")
        indexer_user = setup_value("VMSEC_INDEXER_USERNAME", "Indexer API username")
        indexer_password = setup_value("VMSEC_INDEXER_PASSWORD", "Indexer API password")
        ca_path = setup_value("VMSEC_INDEXER_CA", "Indexer CA certificate path", default="")
        bot_token = setup_value("VMSEC_TELEGRAM_BOT_TOKEN", "Telegram bot token")
        chat_id = setup_value("VMSEC_TELEGRAM_CHAT_ID", "Telegram chat ID")
        thread_id = setup_value("VMSEC_TELEGRAM_THREAD_ID", "Telegram topic/thread ID", default="")

        if not re.fullmatch(r"\d+:[A-Za-z0-9_-]+", bot_token):
            raise SetupError("The Telegram bot token does not have the expected format.")
        if not re.fullmatch(r"-?\d+", chat_id):
            raise SetupError("Telegram chat ID must be numeric.")
        if thread_id and not re.fullmatch(r"\d+", thread_id):
            raise SetupError("Telegram topic/thread ID must be a positive integer.")

        context = build_ssl_context(ca_path)
        api = OpenSearchAPI(indexer_url, indexer_user, indexer_password, context)

        # Verify credentials and TLS before changing configuration. Python 3.13+
        # enables OpenSSL strict X.509 checks by default; older private/Wazuh CAs
        # that omit keyUsage can fail despite being explicitly trusted by this user.
        try:
            api.request("/")
        except LegacyCACompatibilityRequired:
            print(
                "\nWARNING: The supplied CA certificate is missing its keyUsage extension."
            )
            print(
                "This is a legacy/non-RFC-5280 CA profile. The recommended fix is to "
                "reissue the CA certificate with critical keyUsage=keyCertSign,cRLSign "
                "and ensure the Indexer certificate is issued by that CA."
            )
            print(
                "Alternatively, you may explicitly permit this run to use OpenSSL's "
                "less-strict X.509 validation for the Indexer connection only."
            )
            print(
                "CA trust, certificate-chain validation, certificate validity checks, "
                "and hostname verification remain enabled; strict RFC 5280 checks are relaxed."
            )
            consent = tty_input(
                "Proceed with legacy CA compatibility for this run? [y/N]", "N"
            ).strip().lower()
            if consent not in {"y", "yes"}:
                raise SetupError(
                    "Strict certificate validation was retained. Reissue the CA with "
                    "a keyUsage extension, or rerun and explicitly approve legacy compatibility."
                )
            if not disable_x509_strict(api.context):
                raise SetupError(
                    "This Python/OpenSSL build does not expose VERIFY_X509_STRICT; "
                    "reissue the CA certificate with the required keyUsage extension."
                )
            api.request("/")
            print(
                "Indexer TLS validation succeeded using the explicitly approved "
                "legacy-CA compatibility setting for this run."
            )
        else:
            print("Indexer authentication and TLS validation succeeded.")
        ensure_alerting_config_index(api)
        api.request(f"{NOTIFICATIONS_ENDPOINT}/features")
        print("OpenSearch Notifications plugin is available.")

        # Verify Telegram credentials before creating any OpenSearch resources.
        send_telegram_test(bot_token, chat_id, thread_id)
        print("Telegram test message delivered.")

        # Detect an existing monitor conflict before changing the channel configuration.
        existing_monitor = find_existing_monitor(api, CHANNEL_ID, chat_id, thread_id)
        channel_id = configure_channel(api, bot_token)
        configure_monitor(api, channel_id, chat_id, thread_id, existing_monitor)

        print("\nTelegram alerting setup completed.")
        print("OpenSearch Dashboard: Alerting > Monitors > VM Security Telegram Critical Alerts")
        print("Filter: all Wazuh rule levels 12+ plus selected lower-level ClamAV/YARA and Windows Defender detections. Defender categories remain allowlisted; PUA and medium/low YARA events are excluded unless their Wazuh rule level is 12+.")
        print("The bot token is stored in the OpenSearch Notifications webhook URL.")
        print("Restrict Indexer/Dashboard access to trusted administrators.")
        return 0
    except SetupError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        print("\nCancelled.", file=sys.stderr)
        return 130


if __name__ == "__main__":
    raise SystemExit(main())
