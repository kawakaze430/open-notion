"""Run separately after the production frontend build, using a disposable project and Chromium."""

import json
import subprocess
from pathlib import Path
from typing import Any

import pytest

from django.test import Client

from posthog.open_notion_core.models import OpenNotionTenantMembership, OpenNotionUsageLedger


def test_f03_browser(
    live_server: Any, client: Client, django_user_model: Any, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("OPEN_NOTION_FINOPS_RATES", '{"17":{"model":2}}')
    user = django_user_model.objects.create_user(username="operator")
    client.force_login(user)
    OpenNotionTenantMembership.objects.create(tenant_id="17", actor_id=str(user.pk), permissions=["r07:write"])
    frontend = Path(__file__).resolve().parents[3] / "frontend"
    subprocess.run(
        ["node", "bin/open-notion-f03-browser.mjs", str(tmp_path)],
        input=json.dumps({"url": live_server.url, "cookie": client.cookies["sessionid"].value}),
        cwd=frontend,
        text=True,
        timeout=180,
        check=True,
    )
    assert OpenNotionUsageLedger.objects.count() == 3
