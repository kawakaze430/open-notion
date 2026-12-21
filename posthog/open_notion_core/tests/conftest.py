"""Shared regression fixtures for the migrated Open Notion app."""

import secrets

import pytest

from posthog.open_notion_core.auth_guard import SIGNING_SECRET_ENV


@pytest.fixture(autouse=True)
def signing_secret(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv(SIGNING_SECRET_ENV, secrets.token_urlsafe(48))
