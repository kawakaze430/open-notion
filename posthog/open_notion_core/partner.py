"""Bounded requests to operator-configured partner endpoints."""

import os
from typing import Any
from urllib.parse import urlsplit

import requests

from posthog.open_notion_core.auth_guard import AuthGuardError


def partner_post(service: str, path: str, payload: dict[str, Any], key: str = "") -> dict[str, Any]:
    base = os.environ.get(f"OPEN_NOTION_{service}_URL", "").rstrip("/")
    token = os.environ.get(f"OPEN_NOTION_{service}_TOKEN", "")
    url = urlsplit(base)
    if url.scheme != "https" or not url.hostname or not token or url.username or url.query or url.fragment:
        raise AuthGuardError(503, "partner_unconfigured", "The integration is unavailable.")
    headers = {"Authorization": f"Bearer {token}"}
    if key:
        headers["Idempotency-Key"] = key
    try:
        response = requests.post(base + path, json=payload, headers=headers, allow_redirects=False, timeout=(1, 3))
        if response.status_code in (401, 403):
            raise AuthGuardError(403, "partner_denied", "Provider denied the operation.")
        if response.status_code == 429:
            raise AuthGuardError(429, "partner_throttled", "Provider capacity reached.")
        if not 200 <= response.status_code < 300:
            raise ValueError
        body = response.json()
        if not isinstance(body, dict):
            raise ValueError
        return body
    except (requests.RequestException, ValueError) as exc:
        raise AuthGuardError(503, "partner_unavailable", "The integration is unavailable.") from exc
