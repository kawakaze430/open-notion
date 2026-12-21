from __future__ import annotations

import hmac
import json
import time
import base64
import secrets
from concurrent.futures import ThreadPoolExecutor
from threading import Barrier
from typing import Any

import pytest
import time_machine

from django.db import IntegrityError, connection, connections, transaction
from django.test import Client
from django.utils import timezone

from rest_framework.test import APIClient

from posthog.dataclasses import frozen
from posthog.open_notion_core.auth_guard import (
    AuthGuardError,
    append_usage_ledger,
    check_circuit_breaker,
    get_validated_signing_secret,
    record_circuit_failure,
    sha256_hex,
    sign_bearer_token,
)
from posthog.open_notion_core.batch1_repository import decode_cursor, encode_cursor
from posthog.open_notion_core.models import (
    OpenNotionApiKey,
    OpenNotionIdempotencyRecord,
    OpenNotionTenantMembership,
    OpenNotionUsageLedger,
    OpenNotionUsageView,
)

URL = "/api/v2/open-notion/projects/17/usage-views/"
DATA = {"name": "Trace costs", "feature_id": "R07-F01"}
pytestmark = pytest.mark.django_db


def key_for(actor: str = "alice", tenant: str = "17", grant: str = "r07:write") -> str:
    raw = secrets.token_urlsafe(32)
    OpenNotionApiKey.objects.create(
        tenant_id=tenant,
        actor_id=actor,
        name="test",
        key_prefix=raw[:8],
        lookup_hash=sha256_hex(raw),
        permissions=[grant],
    )
    return "ApiKey " + raw


def new_client(key: str) -> APIClient:
    client = APIClient()
    client.credentials(HTTP_AUTHORIZATION=key)
    return client


def write(client: APIClient, data: dict[str, Any], key: str = "create", url: str = URL, method: str = "post") -> Any:
    return getattr(client, method)(url, data, format="json", HTTP_IDEMPOTENCY_KEY=key)


def test_crud_replay_revocation_and_immutable_history() -> None:
    c = new_client(key_for())
    first = write(c, DATA)
    assert first.status_code == 201
    assert first["Cache-Control"] == "no-store"
    assert write(c, DATA).json() == first.json()
    assert write(c, {**DATA, "name": "Other"}).status_code == 409
    assert OpenNotionUsageView.objects.count() == OpenNotionUsageLedger.objects.count() == 1
    other = new_client(key_for("bob"))
    assert write(other, DATA).json()["id"] != first.json()["id"]
    url = URL + first.json()["id"] + "/"
    assert c.get(url).json()["items"][0]["version"] == 1
    payload = {**DATA, "expected_version": 1, "name": "Spans"}
    result = write(c, payload, "rename", url, "patch")
    assert result.json()["version"] == 2
    assert write(c, payload, "stale", url, "patch").status_code == 409
    assert write(c, {"expected_version": 1}, "old", url, "delete").status_code == 409
    for _ in range(2):
        assert write(c, {"expected_version": 2}, "remove", url, "delete").json()["deleted"]
    assert c.get(url).status_code == 404
    assert OpenNotionUsageView.objects.get(pk=first.json()["id"]).version == 3
    assert OpenNotionUsageView.objects.filter(is_deleted=True).count() == 1
    ledger = list(OpenNotionUsageLedger.objects.order_by("sequence"))
    assert len(ledger) == 4
    assert ledger[0].previous_hash == ""
    for previous, current in zip(ledger, ledger[1:], strict=False):
        assert current.previous_hash == previous.entry_hash
        assert current.sequence == previous.sequence + 1
    OpenNotionApiKey.objects.filter(actor_id="alice").update(is_active=False)
    assert write(c, DATA).status_code == 401


def test_membership_scope_and_current_grants() -> None:
    member = OpenNotionTenantMembership.objects.create(tenant_id="17", actor_id="alice", permissions=["r07:write"])
    c = new_client("Bearer " + sign_bearer_token("17", "alice"))
    row = write(c, DATA).json()
    member.permissions = ["r07:read"]
    member.save()
    assert write(c, DATA).status_code == 403
    assert not c.get(URL).json()["can_write"]
    other = new_client(key_for(tenant="18"))
    assert other.get(URL).status_code == 403
    assert other.get(URL.replace("/17/", "/18/") + row["id"] + "/").status_code == 404
    member.is_active = False
    member.save()
    assert c.get(URL).status_code == 403


def test_session_csrf_and_ambiguous_membership(django_user_model: Any) -> None:
    if django_user_model._meta.label_lower == "posthog.user":
        _, team, user = django_user_model.objects.bootstrap("Reports", "actor@example.com", None)
        user.current_team = team
        user.save(update_fields=["current_team"])
        project = str(team.pk)
    else:
        user = django_user_model.objects.create_user(username="actor", email="actor@example.com")
        project = "17"
    url = URL.replace("/17/", f"/{project}/")
    c = Client(enforce_csrf_checks=True)
    c.force_login(user)
    assert c.get(url).status_code == 403
    OpenNotionTenantMembership.objects.create(tenant_id=project, actor_id=str(user.pk), permissions=["r07:write"])
    token = c.get(url)["X-CSRFToken"]
    assert c.post(url, DATA, content_type="application/json", HTTP_IDEMPOTENCY_KEY="1").status_code == 403
    assert (
        c.post(url, DATA, content_type="application/json", HTTP_IDEMPOTENCY_KEY="1", HTTP_X_CSRFTOKEN=token).status_code
        == 201
    )
    other = str(int(project) + 1)
    OpenNotionTenantMembership.objects.create(tenant_id=other, actor_id=str(user.pk), permissions=["r07:read"])
    assert c.get(URL.replace("/17/", f"/{other}/")).status_code == 403
    # Only a host-selected project disambiguates two active memberships.
    assert c.get(url).status_code == (200 if hasattr(user, "current_team_id") else 403)


@pytest.mark.parametrize(
    "header", ["Bearer a.b", "Bearer é.bad", "ApiKey bad", "Basic xyz", "Bearer abc", "Bearer x." + "é" * 64]
)
def test_malformed_credentials(header: str) -> None:
    result = new_client(header).get(URL)
    assert result.status_code == 401
    assert result["Cache-Control"] == "no-store"


@pytest.mark.parametrize(
    "payload",
    [
        [],
        None,
        {"exp": True},
        {"iat": 1, "exp": 2},
        {"iat": 1, "exp": 2**40},
        {"tenant_id": {}, "actor_id": [], "iat": int(time.time()), "exp": int(time.time()) + 600},
    ],
)
def test_signed_but_invalid_claims(payload: object) -> None:
    encoded = base64.urlsafe_b64encode(json.dumps(payload).encode())
    sig = hmac.digest(get_validated_signing_secret(), encoded, "sha256").hex()
    assert new_client(f"Bearer {encoded.decode()}.{sig}").get(URL).status_code == 401


@pytest.mark.parametrize(
    "changes",
    [
        {"name": ""},
        {"tenant_id": "18"},
        {"actor_id": "bob"},
        {"expected_version": True},
        {"name": 3},
        {"feature_id": "R07-F81"},
        {"feature_id": "R07-F00"},
        {"name": "x" * 101},
    ],
)
def test_rejects_invalid_fields(changes: dict[str, Any]) -> None:
    c = new_client(key_for())
    assert write(c, {**DATA, **changes}).status_code == 400
    assert not OpenNotionUsageLedger.objects.exists()


@time_machine.travel("2026-02-01T00:00:00Z", tick=False)
def test_missing_key_cursor_scope_and_pagination() -> None:
    c = new_client(key_for())
    assert c.post(URL, DATA, format="json").status_code == 400
    assert write(c, DATA, "key with spaces").status_code == 400
    assert write(c, DATA, "x" * 256).status_code == 400
    for n in range(3):
        assert write(c, DATA, str(n)).status_code == 201
    OpenNotionUsageView.objects.update(created_at=timezone.now())
    for tenant in ("17", "18"):
        append_usage_ledger(
            tenant_id=tenant,
            actor_id="a",
            resource_id="abc",
            feature_id="R07-F01",
            units_consumed=7,
            cost_usd_micros=123,
        )
    items = []
    page = c.get(URL, {"limit": 2}).json()
    items.extend(page["items"])
    final = c.get(URL, {"limit": 2, "cursor": page["next_cursor"]}).json()
    items.extend(final["items"])
    assert final["next_cursor"] is None
    assert len({x["id"] for x in items}) == len(items) == 3
    assert all(x["units"] == "7" and x["cost_usd_micros"] == "123" for x in items)
    for bad in ({"cursor": "!"}, {"limit": 101}, {"limit": 0}, {"stream": "invalid"}):
        assert c.get(URL, bad).status_code == 400
    for invalid in ("bad", encode_cursor("2026-02-01", "xyz"), encode_cursor(timezone.now().isoformat(), "abc")):
        with pytest.raises(ValueError):
            decode_cursor(invalid)


@pytest.mark.parametrize(
    ("query", "accept"),
    [("?stream=1", "application/json"), ("?stream=true", "application/json"), ("", "text/event-stream")],
)
def test_stream_negotiation(query: str, accept: str) -> None:
    c = new_client(key_for())
    res = c.get(URL + query, HTTP_ACCEPT=accept)
    assert res.status_code == 200
    assert res["Content-Type"] == "text/event-stream"
    assert res.content.startswith(b"event: usage.snapshot\ndata: ")
    assert res["Cache-Control"] == "no-store"


def test_postgres_ledger_trigger_and_rollback() -> None:
    c = new_client(key_for())
    assert write(c, DATA).status_code == 201
    for sql in ("UPDATE open_notion_usage_ledger SET units_consumed=0", "DELETE FROM open_notion_usage_ledger"):
        with pytest.raises(IntegrityError, match="append-only"), transaction.atomic(), connection.cursor() as cursor:
            cursor.execute(sql)
    with connection.cursor() as cursor:
        cursor.execute("ALTER TABLE open_notion_usage_ledger ADD CONSTRAINT fail_next CHECK (sequence < 2)")
    with pytest.raises(IntegrityError), transaction.atomic():
        write(c, DATA, "second")
    assert (
        OpenNotionUsageLedger.objects.count()
        == OpenNotionUsageView.objects.count()
        == OpenNotionIdempotencyRecord.objects.count()
        == 1
    )
    with pytest.raises(ValueError, match="nonnegative"):
        append_usage_ledger(
            tenant_id="17", actor_id="a", resource_id="r", feature_id="f", units_consumed=-1, cost_usd_micros=0
        )


@frozen
class ProbeResult:
    report_id: str
    outcome: str


@pytest.mark.django_db(transaction=True)
def test_simultaneous_requests_and_half_open_probe() -> None:
    key = key_for()
    barrier = Barrier(4, timeout=15)
    record_circuit_failure("17", "api", failure_threshold=1, cooldown_seconds=0)

    def run(_: int) -> ProbeResult:
        try:
            c = new_client(key)
            barrier.wait()
            result = write(c, DATA)
            assert result.status_code == 201
            try:
                outcome = check_circuit_breaker("17", "api")
            except AuthGuardError as exc:
                assert exc.status_code == 503
                outcome = "blocked"
            return ProbeResult(report_id=result.json()["id"], outcome=outcome)
        finally:
            connections.close_all()

    with ThreadPoolExecutor(max_workers=4) as pool:
        results = list(pool.map(run, range(4)))
    assert len({r.report_id for r in results}) == 1
    assert sorted(r.outcome for r in results) == ["blocked", "blocked", "blocked", "half_open"]
    assert (
        OpenNotionUsageView.objects.count()
        == OpenNotionIdempotencyRecord.objects.count()
        == OpenNotionUsageLedger.objects.count()
        == 1
    )
