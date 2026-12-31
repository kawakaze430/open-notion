"""Run separately after the production frontend build, using a disposable project and Chromium."""

import json
import subprocess
from pathlib import Path
from typing import Any

from django.test import Client

from posthog.open_notion_core.models import OpenNotionTenantMembership, OpenNotionUsageLedger
from posthog.open_notion_core.tests.test_f12_isolated import partners as partners


def test_f12_browser(
    live_server: Any, client: Client, django_user_model: Any, tmp_path: Path, partners: list[dict[str, Any]]
) -> None:
    user = django_user_model.objects.create_user(username="operator")
    client.force_login(user)
    OpenNotionTenantMembership.objects.create(tenant_id="17", actor_id=str(user.pk), permissions=["r07:write"])
    frontend = Path(__file__).resolve().parents[3] / "frontend"
    subprocess.run(
        ["node", "bin/open-notion-f12-browser.mjs", str(tmp_path)],
        input=json.dumps({"url": live_server.url, "cookie": client.cookies["sessionid"].value}),
        cwd=frontend,
        text=True,
        timeout=180,
        check=True,
    )
    assert [call["arguments"] for call in partners] == [{"query": "launch"}]
    assert OpenNotionUsageLedger.objects.count() == 5
