#!/usr/bin/env python3
"""Provision OpenSearch Notifications + Alerting for Wazuh critical alerts."""
from __future__ import annotations

import base64
import getpass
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
MIN_WAZUH_LEVEL = 12
MONITOR_ENDPOINT = "/_plugins/_alerting/monitors"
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


def build_monitor(channel_id: str, chat_id: str, thread_id: str = "") -> dict[str, Any]:
    """Build a query-level monitor for Wazuh critical (rule level >= 12) alerts."""
    message_text = (
        "🚨 WAZUH CRITICAL SECURITY ALERT(S)\n"
        "The following Wazuh alert(s) were detected in the last minute:\n\n"
        "{{#ctx.results.0.hits.hits}}"
        "Agent: {{_source.agent.name}}\n"
        "IP: {{_source.agent.ip}}\n"
        "Rule: {{_source.rule.id}} | Level: {{_source.rule.level}}\n"
        "Description: {{_source.rule.description}}\n"
        "Time: {{_source.timestamp}}\n\n"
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
                        "size": 5,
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
                                    {
                                        "range": {
                                            "rule.level": {"gte": MIN_WAZUH_LEVEL}
                                        }
                                    },
                                ]
                            }
                        },
                    },
                }
            }
        ],
        "triggers": [
            {
                "name": "Critical Wazuh alert",
                "severity": "1",
                "condition": {
                    "script": {
                        "source": "ctx.results[0].hits.total.value > 0",
                        "lang": "painless",
                    }
                },
                "actions": [
                    {
                        "name": "Send critical alert to Telegram",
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
    """Read a prompt without buffered read/write switching on the controlling TTY.

    The bootstrap is commonly invoked as curl | sudo bash, so stdin is the
    installer pipe rather than the user's terminal. Opening /dev/tty with
    Python's buffered r+ mode is unsafe here: switching that non-seekable
    character device from write to read can raise "File or stream is not
    seekable". Use its file descriptor directly instead.
    """
    prompt_text = prompt
    if default:
        prompt_text += f" [{default}]"
    prompt_text += ": "

    fd: int | None = None
    try:
        if sys.stdin.isatty():
            value = input(prompt_text)
        else:
            fd = os.open("/dev/tty", os.O_RDWR | getattr(os, "O_NOCTTY", 0))
            if not os.isatty(fd):
                raise OSError("the controlling device is not a TTY")
            os.write(fd, prompt_text.encode("utf-8"))
            entered = bytearray()
            while True:
                character = os.read(fd, 1)
                if not character:
                    raise EOFError
                if character in (b"\\n", b"\\r"):
                    break
                entered.extend(character)
            value = entered.decode("utf-8")
    except OSError as exc:
        reason = getattr(exc, "strerror", None) or str(exc)
        raise SetupError(
            "Cannot access an interactive terminal (/dev/tty): "
            f"{reason}. This usually means the SSH session has no allocated PTY. "
            "Reconnect with a PTY, or download manager-install.sh to a file and run "
            "it with sudo bash so standard input remains attached to your terminal."
        ) from exc
    except EOFError as exc:
        raise SetupError(
            "No input was received from the terminal. Run the Manager installer "
            "from an interactive SSH session with a PTY."
        ) from exc
    finally:
        if fd is not None:
            os.close(fd)
    return value or default

def prompt_secret(prompt: str) -> str:
    try:
        value = getpass.getpass(prompt)
    except (EOFError, OSError) as exc:
        reason = getattr(exc, "strerror", None) or str(exc)
        raise SetupError(
            "Could not read a hidden value from the terminal: "
            f"{reason}. Use an interactive SSH session with a PTY."
        ) from exc
    return value.strip()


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
    existing = api.request(f"{endpoint}?config_id={CHANNEL_ID}")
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


def find_existing_monitor(
    api: OpenSearchAPI, channel_id: str, chat_id: str, thread_id: str
) -> str | None:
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
        # OpenSearch stores monitor fields inside the top-level "monitor" object.
        source = document.get("monitor", document)
        if source.get("name") == MONITOR_NAME:
            exact_hits.append((hit, source))
    if not exact_hits:
        return None

    hit, source = exact_hits[0]
    if not monitor_matches_settings(source, channel_id, chat_id, thread_id):
        raise SetupError(
            f"A monitor named '{MONITOR_NAME}' already exists with different settings or a "
            "different notification destination. Review or remove that monitor in OpenSearch "
            "Alerting, then rerun to apply the new Telegram chat/topic."
        )
    return str(hit.get("_id", ""))


def configure_monitor(
    api: OpenSearchAPI,
    channel_id: str,
    chat_id: str,
    thread_id: str,
    existing_monitor_id: str | None = None,
) -> str:
    if existing_monitor_id:
        print("The managed critical-alert monitor already exists with these Telegram settings; leaving it unchanged.")
        return existing_monitor_id

    result = api.request(
        MONITOR_ENDPOINT,
        method="POST",
        payload=build_monitor(channel_id, chat_id, thread_id),
    )
    monitor_id = result.get("_id")
    if not monitor_id:
        raise SetupError(f"OpenSearch did not return a monitor ID: {result}")
    print(f"Created the critical-alert monitor (ID: {monitor_id}).")
    return str(monitor_id)


def main() -> int:
    try:
        print("\nTelegram notification setup")
        print("This creates an OpenSearch webhook channel and a 1-minute critical-alert monitor.")
        print("The monitor sends Wazuh rule-level 12+ alerts from wazuh-alerts-*.\n")

        indexer_url = tty_input("Wazuh Indexer HTTPS URL", "https://localhost:9200").strip()
        indexer_user = tty_input("Indexer API username", "admin").strip()
        indexer_password = prompt_secret("Indexer API password: ")
        if not indexer_password:
            raise SetupError("Indexer API password cannot be empty.")

        default_ca = "/etc/wazuh-indexer/certs/root-ca.pem"
        if not Path(default_ca).is_file():
            default_ca = ""
        ca_path = tty_input(
            "Indexer CA certificate path (blank uses system trust)", default_ca
        ).strip()

        bot_token = prompt_secret("Telegram bot token: ")
        chat_id = tty_input(
            "Telegram chat ID (numeric; include -100 prefix for groups)"
        ).strip()
        thread_id = tty_input(
            "Telegram topic/thread ID (leave blank for general chat)"
        ).strip()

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
        api.request(
            f"{MONITOR_ENDPOINT}/_search",
            method="POST",
            payload={"size": 0, "query": {"match_none": {}}},
        )
        print("OpenSearch Alerting plugin is available.")
        api.request(f"{NOTIFICATIONS_ENDPOINT}/features")
        print("OpenSearch Notifications plugin is available.")

        # Verify Telegram credentials before creating any OpenSearch resources.
        send_telegram_test(bot_token, chat_id, thread_id)
        print("Telegram test message delivered.")

        # Detect an existing monitor conflict before changing the channel configuration.
        existing_monitor_id = find_existing_monitor(api, CHANNEL_ID, chat_id, thread_id)
        channel_id = configure_channel(api, bot_token)
        configure_monitor(api, channel_id, chat_id, thread_id, existing_monitor_id)

        print("\nTelegram alerting setup completed.")
        print("OpenSearch Dashboard: Alerting > Monitors > VM Security Telegram Critical Alerts")
        print("Threshold: Wazuh rule.level >= 12 (critical), checked every minute.")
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
