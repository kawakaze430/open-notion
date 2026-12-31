"""Redact before writing any event, retry or dead letter."""

from __future__ import annotations

import re
import hmac
import html
import json
import base64
import hashlib
import unicodedata
from ipaddress import IPv6Address
from typing import Any, NamedTuple
from urllib.parse import unquote

FEATURE_ID = "R07-F07"
CONTRACT_ID = "OWN-14"
SCHEMA_VERSION = "contracts.telemetry.otel.v1+contracts.flags.eval.v1"
RATE_LIMIT_BUCKET = "r07-f07"
CIRCUIT_BREAKER_SERVICE_PREFIX = "r07-f07-pii"
ROUTE_KEY_POST = "r07-f07:post"
CLOUDEVENT_TYPE = "com.strataiq.r07.zero_pii_edge_ingress_scrubbing.v1"
VALID_MODES: frozenset[str] = frozenset({"pseudonymize", "redact"})
COST_PER_RECORD_USD_MICROS = 100
MAX_LIST_LIMIT = 200

PII_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("secret", re.compile(r"(?i)\b(?:bearer|password|token|api[_-]?key|secret)\b[\s:=]+[^\s,;]+")),
    ("api_token", re.compile(r"(?i)\b(?:sk_(?:test|live)_|sk-|ghp_)[a-z0-9_-]{8,}\b")),
    ("aws_access_key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("jwt", re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b")),
    ("iban", re.compile(r"\b[A-Z]{2}\d{2}[A-Z0-9]{11,30}\b")),
    ("email", re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")),
    (
        "credit_card",
        re.compile(r"\b(?:(?:\d{4}[-\s]?){3}\d{4}|3[47]\d{2}[-\s]?\d{6}[-\s]?\d{5}|\d{13,16})\b"),
    ),
    ("ssn", re.compile(r"\b\d{3}-\d{2}-\d{4}\b")),
    (
        "ipv6",
        re.compile(r"(?<![\w:])(?=[0-9a-fA-F]{0,4}:)[0-9a-fA-F:]{2,39}(?:\.\d{1,3}){0,3}(?![\w:])"),
    ),
    (
        "ipv4",
        re.compile(
            r"\b(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}"
            r"(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\b"
        ),
    ),
    (
        "phone",
        re.compile(r"(?<!\w)(?:\+\d{1,3}[-.\s]?)?(?:\(\d{3}\)|\d{3})[-.\s]\d{3}[-.\s]\d{4}(?!\w)"),
    ),
)


def is_valid_luhn(candidate: str) -> bool:
    """Validate payment card numbers with the Luhn mod-10 checksum to prevent false positives."""
    digits = [int(ch) for ch in candidate if ch.isdigit()]
    if len(digits) < 13 or len(digits) > 19:
        return False
    checksum = 0
    parity = len(digits) % 2
    for idx, digit in enumerate(digits):
        val = digit
        if idx % 2 == parity:
            val *= 2
            if val > 9:
                val -= 9
        checksum += val
    return checksum % 10 == 0


def compute_backoff_schedule(
    *,
    tenant_id: str,
    seed_key: str,
    secret: bytes,
    max_attempts: int = 5,
    initial_delay_ms: int = 250,
    max_delay_ms: int = 16_000,
) -> list[int]:
    """Compute deterministic HMAC-SHA256 full-jitter exponential backoff delays in ms."""
    schedule: list[int] = []
    for attempt in range(max(1, max_attempts)):
        cap = min(max_delay_ms, int(initial_delay_ms * (2**attempt)))
        digest = hmac.new(secret, f"{tenant_id}:{seed_key}:attempt:{attempt}".encode(), hashlib.sha256).digest()
        jitter_ratio = int.from_bytes(digest[:4], "big") / float(0xFFFFFFFF)
        delay_ms = max(1, int(round(cap * (0.25 + 0.75 * jitter_ratio))))
        schedule.append(delay_ms)
    return schedule


def _pseudonymize_value(
    signing_secret: bytes,
    tenant_id: str,
    kind: str,
    raw_value: str,
) -> str:
    message = f"{tenant_id}:{kind}:{raw_value}".encode()
    digest = hmac.new(signing_secret, message, hashlib.sha256).hexdigest()[:16]
    return f"pii_{digest}"


def _normalize_for_inspection(text: str) -> str:
    normalized = unicodedata.normalize("NFKC", text)
    for _ in range(3):
        decoded = unicodedata.normalize("NFKC", unquote(html.unescape(normalized)))
        if normalized == decoded:
            break
        normalized = decoded
    return normalized


def _scrub_string(
    text: str,
    *,
    tenant_id: str,
    mode: str,
    signing_secret: bytes | None,
    counts: dict[str, int],
) -> str:
    # Decode only for inspection. Encoded content containing PII is removed as a unit.
    normalized = _normalize_for_inspection(text)
    if re.search(r"%[a-fA-F0-9]{2}", normalized):
        counts["secret"] += 1
        return "[REDACTED:ENCODED]"
    if re.fullmatch(r"[A-Za-z0-9_+/-]{8,}={0,2}", normalized):
        try:
            raw_bytes = base64.b64decode(normalized + "=" * (-len(normalized) % 4), altchars=b"-_", validate=True)
            decoded_text = raw_bytes.decode("utf-8")
        except ValueError:
            pass
        else:
            if decoded_text.isprintable():
                counts["secret"] += 1
                return "[REDACTED:ENCODED]"
    scrubbed = normalized
    for kind, pattern in PII_PATTERNS:

        def _replace(match: re.Match[str], *, pii_kind: str = kind) -> str:
            matched_text = match.group(0)
            if pii_kind == "credit_card" and not is_valid_luhn(matched_text):
                return matched_text
            if pii_kind == "ipv6":
                try:
                    IPv6Address(matched_text)
                except ValueError:
                    return matched_text
            counts[pii_kind] += 1
            if mode == "redact":
                return f"[REDACTED:{pii_kind.upper()}]"
            if signing_secret is None:
                raise ValueError("Missing pseudonymization secret.")
            return _pseudonymize_value(signing_secret, tenant_id, pii_kind, matched_text)

        scrubbed = pattern.sub(_replace, scrubbed)
    return text if scrubbed == normalized else scrubbed


def _scrub_value(
    value: Any,
    *,
    tenant_id: str,
    mode: str,
    signing_secret: bytes | None,
    counts: dict[str, int],
) -> Any:
    if isinstance(value, str):
        return _scrub_string(
            value,
            tenant_id=tenant_id,
            mode=mode,
            signing_secret=signing_secret,
            counts=counts,
        )
    if isinstance(value, dict):
        result: dict[str, Any] = {}
        for key, item in value.items():
            normalized = re.sub("[^a-z]", "", _normalize_for_inspection(key).casefold())
            safe_key = _scrub_string(key, tenant_id=tenant_id, mode=mode, signing_secret=signing_secret, counts=counts)
            if safe_key in result:
                raise ValueError("Ambiguous keys after redaction.")
            if safe_key == "[REDACTED:ENCODED]" or re.search(
                r"password|authorization|token|apikey|secret|cookie|credential|privatekey|email|ssn|phone|mobile|telephone",
                normalized,
            ):
                counts["secret"] += 1
                result[safe_key] = "[REDACTED:SECRET]"
            else:
                result[safe_key] = _scrub_value(
                    item, tenant_id=tenant_id, mode=mode, signing_secret=signing_secret, counts=counts
                )
        return result
    if type(value) is int and 13 <= len(str(value)) <= 19 and is_valid_luhn(str(value)):
        counts["credit_card"] += 1
        return "[REDACTED:CREDIT_CARD]"
    if isinstance(value, list):
        return [
            _scrub_value(
                item,
                tenant_id=tenant_id,
                mode=mode,
                signing_secret=signing_secret,
                counts=counts,
            )
            for item in value
        ]
    return value


class ScrubbedDelivery(NamedTuple):
    payload: dict[str, Any]
    checksum: str
    signature: str


def scrub_ingress_payload(
    *,
    tenant_id: str,
    source_stream: str,
    records: list[dict[str, Any]],
    mode: str = "pseudonymize",
    downstream_target: str = "default",
    idempotency_key: str,
    signing_secret: bytes,
    actor_id: str,
    fallback_used: bool = False,
) -> ScrubbedDelivery:
    """Scrub PII/secrets, compute HMAC-jittered backoff schedule, and sign CloudEvents 1.0 webhook."""
    if not isinstance(mode, str) or mode not in VALID_MODES:
        raise ValueError(f"Unsupported scrubbing mode: {mode!r}")

    for name in (source_stream, downstream_target):
        if not isinstance(name, str) or not re.fullmatch(r"[a-zA-Z][a-zA-Z0-9_-]{0,63}", name):
            raise ValueError("Invalid delivery route.")
    if not isinstance(records, list) or not 1 <= len(records) <= 500 or not all(isinstance(r, dict) for r in records):
        raise ValueError("Supply 1 to 500 records.")
    identity = json.dumps([tenant_id, actor_id, source_stream, downstream_target, idempotency_key])
    event_id = hmac.new(signing_secret, identity.encode(), hashlib.sha256).hexdigest()
    redaction_counts: dict[str, int] = {kind: 0 for kind, _ in PII_PATTERNS}
    scrubbed_records: list[dict[str, Any]] = [
        _scrub_value(
            record,
            tenant_id=tenant_id,
            mode=mode,
            signing_secret=signing_secret if mode == "pseudonymize" else None,
            counts=redaction_counts,
        )
        for record in records
    ]

    backoff_schedule_ms = compute_backoff_schedule(
        tenant_id=tenant_id,
        seed_key=event_id,
        secret=signing_secret,
    )
    retry_policy: dict[str, Any] = {
        "strategy": "exponential_backoff_hmac_jitter",
        "max_attempts": len(backoff_schedule_ms),
        "initial_delay_ms": 250,
        "backoff_multiplier": 2.0,
        "max_delay_ms": 16000,
        "jitter": "deterministic_hmac_full",
        "schedule_ms": backoff_schedule_ms,
        "downstream_target": downstream_target,
        "dead_letter_topic": f"dlq.r07.f07.{source_stream}",
    }

    canonical_payload = json.dumps(
        {
            "tenant_id": tenant_id,
            "source_stream": source_stream,
            "downstream_target": downstream_target,
            "mode": mode,
            "fallback_used": fallback_used,
            "redaction_counts": redaction_counts,
            "scrubbed_records": scrubbed_records,
        },
        sort_keys=True,
        separators=(",", ":"),
    )
    audit_checksum = hashlib.sha256(canonical_payload.encode()).hexdigest()
    webhook_signature = hmac.new(signing_secret, canonical_payload.encode("utf-8"), hashlib.sha256).hexdigest()

    cloudevent: dict[str, Any] = {
        "specversion": "1.0",
        "id": event_id,
        "source": f"/strataiq/tenants/{tenant_id}/streams/{source_stream}",
        "type": CLOUDEVENT_TYPE,
        "datacontenttype": "application/json",
        "subject": downstream_target,
        "data": {
            "contract_id": CONTRACT_ID,
            "tenant_id": tenant_id,
            "source_stream": source_stream,
            "downstream_target": downstream_target,
            "mode": mode,
            "fallback_used": fallback_used,
            "records": scrubbed_records,
            "record_count": len(scrubbed_records),
            "total_redactions": sum(redaction_counts.values()),
            "redaction_counts": redaction_counts,
            "audit_checksum": audit_checksum,
            "webhook_signature_hmac_sha256": webhook_signature,
        },
    }

    result_payload: dict[str, Any] = {
        "feature_id": FEATURE_ID,
        "contract_id": CONTRACT_ID,
        "schema_version": SCHEMA_VERSION,
        "tenant_id": tenant_id,
        "source_stream": source_stream,
        "downstream_target": downstream_target,
        "mode": mode,
        "fallback_used": fallback_used,
        "record_count": len(scrubbed_records),
        "total_redactions": sum(redaction_counts.values()),
        "redaction_counts": redaction_counts,
        "scrubbed_records": scrubbed_records,
        "delivery": {"event_id": event_id, "state": "pending", "attempt": 0, "due_ms": 0},
        "retry_policy": retry_policy,
        "audit_checksum": audit_checksum,
        "cloudevent_signature_hmac_sha256": webhook_signature,
        "cloudevent": cloudevent,
    }
    return ScrubbedDelivery(result_payload, audit_checksum, webhook_signature)


def transition_delivery(
    payload: dict[str, Any], *, event_id: str, attempt: int, action: str, now_ms: int
) -> dict[str, Any]:
    """Use under a row lock. Stale callbacks cannot advance or resurrect a delivery."""
    delivery = payload["delivery"]
    if delivery["event_id"] != event_id or delivery["attempt"] != attempt:
        return payload
    state = delivery["state"]
    if state == "acknowledged" or now_ms < delivery["due_ms"]:
        return payload
    schedule = payload["retry_policy"]["schedule_ms"]
    next_delivery = {**delivery, "attempt": attempt + 1, "due_ms": now_ms}
    if state == "dead_letter":
        if action != "replay":
            return payload
        next_delivery.update(state="pending", retries=0)
    elif action == "ack":
        next_delivery.update(state="acknowledged")
    elif action == "fail":
        retries = delivery.get("retries", 0)
        if retries >= len(schedule):
            next_delivery.update(state="dead_letter")
        else:
            next_delivery.update(state="retry", retries=retries + 1, due_ms=now_ms + schedule[retries])
    else:
        raise ValueError("Invalid delivery transition.")
    return {**payload, "delivery": next_delivery}
