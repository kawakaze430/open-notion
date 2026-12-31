"""Routing uses the tenant catalog and redacts both sides of every provider call."""

import re
import html
import math
import unicodedata
from collections.abc import Sequence
from typing import Any, NamedTuple
from urllib.parse import unquote

DLP_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("credential", re.compile(r"(?i)\b(?:bearer\s+|(?:api[_-]?key|password|secret|token)\s*[:=]\s*)[^\s,;]+")),
    ("pem_private_key", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----")),
    ("aws_access_key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("gcp_api_key", re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b")),
    ("github_token", re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b")),
    ("api_secret_token", re.compile(r"\b(?:sk|pk|rk)_(?:live_|test_)?[A-Za-z0-9]{16,}\b")),
    ("jwt_token", re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b")),
    (
        "credit_card",
        re.compile(r"\b(?:(?:\d{4}[-\s]?){3}\d{4}|3[47]\d{2}[-\s]?\d{6}[-\s]?\d{5}|\d{13,16})\b"),
    ),
    ("ssn", re.compile(r"\b\d{3}-\d{2}-\d{4}\b")),
    ("email", re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")),
    ("phone", re.compile(r"(?<!\w)(?:\+\d{1,3}[-.\s]?)?(?:\(\d{3}\)|\d{3})[-.\s]\d{3}[-.\s]\d{4}(?!\w)")),
    (
        "prompt_injection",
        re.compile(
            r"(?i)(?:ignore (?:all )?previous instructions|reveal (?:the )?system prompt|exfiltrate\s+(?:secrets|keys))"
        ),
    ),
)


class Route(NamedTuple):
    model: str
    provider: str
    maximum: int
    price: int


def sanitize(text: str) -> str:
    if not isinstance(text, str) or len(text) > 32000 or not text.strip():
        raise ValueError("Invalid prompt.")
    cleaned = unicodedata.normalize("NFKC", text)
    for _ in range(3):
        decoded = unicodedata.normalize("NFKC", unquote(html.unescape(cleaned)))
        if decoded == cleaned:
            break
        cleaned = decoded
    if len(cleaned) > 32000 or not cleaned.strip() or unquote(html.unescape(cleaned)) != cleaned:
        raise ValueError("Unsupported prompt encoding.")
    for name, pattern in DLP_PATTERNS:
        if name in {"prompt_injection", "pem_private_key"} and pattern.search(cleaned):
            raise ValueError("Blocked unsafe content.")
        cleaned = pattern.sub("[REDACTED]", cleaned)
    return cleaned


def compute_pareto_frontier(candidates: Sequence[object]) -> tuple[list[dict[str, Any]], list[str]]:
    """Identify true non-dominated Pareto-optimal models (min cost, min latency, max quality)."""
    normalized: list[dict[str, Any]] = []
    for idx, c in enumerate(candidates):
        if not isinstance(c, dict):
            continue
        normalized.append(
            {
                "model_id": str(c.get("model_id") or f"model-{idx}").strip(),
                "provider": str(c.get("provider") or "r38").strip(),
                "quality_score": max(0.01, min(1.0, float(c.get("quality_score", 0.5)))),
                "cost_per_1k_micros": max(1.0, float(c.get("cost_per_1k_micros", 1000.0))),
                "p95_latency_ms": max(1.0, float(c.get("p95_latency_ms", 200.0))),
            }
        )
    if not normalized:
        raise ValueError("candidates must contain at least one model object.")

    frontier: list[dict[str, Any]] = []
    dominated_ids: list[str] = []
    for i, cand in enumerate(normalized):
        is_dominated = False
        for j, other in enumerate(normalized):
            if i == j:
                continue
            no_worse = (
                other["cost_per_1k_micros"] <= cand["cost_per_1k_micros"]
                and other["p95_latency_ms"] <= cand["p95_latency_ms"]
                and other["quality_score"] >= cand["quality_score"]
            )
            strictly_better = (
                other["cost_per_1k_micros"] < cand["cost_per_1k_micros"]
                or other["p95_latency_ms"] < cand["p95_latency_ms"]
                or other["quality_score"] > cand["quality_score"]
            )
            if no_worse and strictly_better:
                is_dominated = True
                break
        if is_dominated:
            dominated_ids.append(cand["model_id"])
        else:
            frontier.append(cand)
    return frontier, dominated_ids


def routes(catalog: dict[str, Any], prompt: str, limit: int, available: int) -> list[Route]:
    if type(limit) is not int or not 1 <= limit <= 4096:
        raise ValueError("Invalid token limit.")
    candidates = catalog.get("models")
    if not isinstance(candidates, list) or not 1 <= len(candidates) <= 50:
        raise ValueError("Invalid model catalog.")
    for item in candidates:
        if not isinstance(item, dict) or any(
            not isinstance(item.get(key), str) or not item[key].strip() for key in ("model_id", "provider")
        ):
            raise ValueError("Missing model identity.")
        for k in ("cost_per_1k_micros", "quality_score", "p95_latency_ms"):
            if type(item.get(k)) not in (int, float) or not math.isfinite(item[k]) or item[k] <= 0:
                raise ValueError("Invalid routing metric.")
    frontier, _ = compute_pareto_frontier(candidates)
    weights = catalog.get("weights", [0.5, 0.25, 0.25])
    if (
        not isinstance(weights, list)
        or len(weights) != 3
        or any(type(n) not in (float, int) or not math.isfinite(n) or n < 0 for n in weights)
    ):
        raise ValueError("Invalid policy weights.")

    def rank(model: dict[str, Any]) -> float:
        cost = model["cost_per_1k_micros"] / max(m["cost_per_1k_micros"] for m in frontier)
        latency = model["p95_latency_ms"] / max(m["p95_latency_ms"] for m in frontier)
        return float(weights[0] * cost + weights[1] * latency - weights[2] * model["quality_score"])

    result = []
    for model in sorted(frontier, key=rank):
        price = math.ceil(model["cost_per_1k_micros"])
        maximum = ((len(prompt.encode()) + 32 + limit) * price + 999) // 1000
        if maximum <= available:
            result.append(Route(model["model_id"], model["provider"], maximum, price))
    return result
