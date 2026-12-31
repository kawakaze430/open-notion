"""Run separately after the production frontend build, using a disposable project and Chromium."""

import os
import json
import secrets
import subprocess
from pathlib import Path
from typing import Any

from unittest.mock import patch

from django.test import Client

from posthog.open_notion_core.models import OpenNotionTenantMembership, OpenNotionUsageLedger
from posthog.open_notion_core.tests.test_f07_isolated import pii_key as pii_key


@patch.dict(os.environ, OPEN_NOTION_PII_KEY=secrets.token_urlsafe(48))
def test_f07_browser(live_server: Any, client: Client, django_user_model: Any, tmp_path: Path) -> None:
    user = django_user_model.objects.create_user(username="operator")
    client.force_login(user)
    OpenNotionTenantMembership.objects.create(tenant_id="17", actor_id=str(user.pk), permissions=["r07:write"])
    frontend = Path(__file__).resolve().parents[3] / "frontend"
    subprocess.run(
        ["node", "bin/open-notion-f07-browser.mjs", str(tmp_path)],
        input=json.dumps({"url": live_server.url, "cookie": client.cookies["sessionid"].value}),
        cwd=frontend,
        text=True,
        timeout=180,
        check=True,
    )
    assert OpenNotionUsageLedger.objects.count() == 3
