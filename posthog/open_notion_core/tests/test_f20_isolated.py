"""Exercise the production routes with migrated PostgreSQL and real credentials."""

from __future__ import annotations

import hmac
import json
import time
import secrets
from collections.abc import Iterator
from concurrent.futures import ThreadPoolExecutor
from threading import Barrier
from typing import Any

import pytest
from unittest.mock import patch

from django.db import connections
from django.http import StreamingHttpResponse
from django.test import Client

from rest_framework.test import APIClient

from posthog.open_notion_core.feature_models.f20_models import OpenNotionF20BillingEntitlementState, StripeReceipt
from posthog.open_notion_core.features.f20_stripe_events import active_receipt
from posthog.open_notion_core.features.f20_stripe_usage_billing import BillingPlan, billing_plan
from posthog.open_notion_core.models import (
    OpenNotionApiKey,
    OpenNotionCircuitBreakerState,
    OpenNotionIdempotencyRecord,
    OpenNotionTenantMembership,
    OpenNotionUsageLedger,
)
from posthog.open_notion_core.tests.test_usage_views import key_for, new_client, write

pytestmark = pytest.mark.django_db
URL = "/api/v2/open_notion/f20/stripe-billing/"
ALIAS = "/api/v2/open_notion/stripe-usage-metering-self-serve-billing/"
WEBHOOK = URL + "webhook/"
DATA: dict[str, Any] = {"plan_tier": "free", "seats_requested": 2, "usage_windows": [{"window_id": "A", "units": 17}]}


@pytest.fixture
def secret(monkeypatch: pytest.MonkeyPatch) -> str:
    key = "whsec_" + secrets.token_urlsafe(32)
    monkeypatch.setenv("OPEN_NOTION_STRIPE_WEBHOOK_SECRETS", "whsec_" + secrets.token_urlsafe(32) + "," + key)
    monkeypatch.setenv("OPEN_NOTION_STRIPE_CUSTOMERS", json.dumps({"cus_A": "17", "cus_B": "18"}))
    monkeypatch.setenv("OPEN_NOTION_STRIPE_PRICES", json.dumps({"price_A": "pro", "price_B": "enterprise"}))
    return key


@pytest.fixture(autouse=True)
def stream_cap(settings: Any) -> None:
    settings.SSE_MAX_CONCURRENT_STREAMS_PER_PROCESS = 8


def _stream_chunks(response: object) -> list[bytes]:
    assert isinstance(response, StreamingHttpResponse)
    chunks = response.streaming_content
    assert isinstance(chunks, Iterator)
    return list(chunks)


def test_authenticated_stream_respects_capacity(settings: Any) -> None:
    settings.SSE_MAX_CONCURRENT_STREAMS_PER_PROCESS = 0
    response = new_client(key_for()).get(URL, HTTP_ACCEPT="text/event-stream")
    assert response.status_code == 503
    assert response.has_header("Retry-After")


def test_authentication_and_scopes() -> None:
    response = APIClient().get(URL)
    assert response.status_code == 401
    assert response["Cache-Control"] == "no-store"
    assert new_client(key_for(grant="unrelated:read")).get(URL).status_code == 403
    assert write(new_client(key_for(grant="r07:read")), DATA, url=URL).status_code == 403
    assert new_client(key_for()).get(URL + "?project_id=88").status_code == 403


def test_replay_scopes_versioned_edits_and_deletion() -> None:
    client = new_client(key_for())
    created = write(client, DATA, url=URL)
    assert created.status_code == 201
    row = created.json()["record"]
    assert row["version"] == 1
    assert row["actor_id"] == "alice"
    assert row["payload_json"]["cloudevent"]["type"] == "com.strataiq.r07.stripe_usage_metering_self_serve_billing.v1"
    assert write(client, DATA, url=ALIAS).json() == created.json()
    assert write(client, {**DATA, "schema_version": 1}, url=URL).status_code == 409
    other = new_client(key_for(actor="bob"))
    assert write(other, DATA, url=URL).status_code == 409
    second = {**DATA, "usage_windows": [{"window_id": "B", "units": 9}]}
    assert write(other, second, url=URL).json()["record"]["id"] != row["id"]
    assert OpenNotionUsageLedger.objects.count() == 2
    page = client.get(URL + "?limit=1").json()
    assert page["count"] == 1 and page["next_cursor"]
    assert client.get(URL, {"cursor": page["next_cursor"]}).json()["count"] == 1
    detail = URL + row["id"] + "/"
    assert client.get(URL, {"id": row["id"]}).json()["record"] == row
    assert new_client(key_for(tenant="99")).get(detail).status_code == 404
    assert write(client, {"status": "reviewed"}, "bad", detail, "patch").status_code == 400
    update = {"expected_version": 1, "status": "reviewed"}
    edited = write(client, update, "edit", detail, "patch")
    assert edited.status_code == 200 and edited.json()["record"]["version"] == 2
    assert write(client, update, "edit", detail, "patch").json() == edited.json()
    assert write(client, update, "stale", detail, "patch").status_code == 409
    assert write(client, {"expected_version": 1}, "old", detail, "delete").status_code == 409
    deleted = write(client, {"expected_version": 2}, "remove", detail, "delete")
    assert deleted.status_code == 200 and deleted.json()["id"] == row["id"]
    assert write(client, {"expected_version": 2}, "remove", detail, "delete").json() == deleted.json()
    assert client.get(detail).status_code == 404
    assert write(client, DATA, "reuse", URL).status_code == 409
    assert OpenNotionUsageLedger.objects.count() == 4
    assert OpenNotionIdempotencyRecord.objects.count() == 4
    OpenNotionApiKey.objects.filter(actor_id="alice").update(is_active=False)
    assert write(client, DATA, url=URL).status_code == 401


@pytest.mark.parametrize(
    ("suffix", "accept"),
    [("?stream=1", "application/json"), ("?stream=true", "application/json"), ("", "text/event-stream")],
)
def test_production_stream(suffix: str, accept: str) -> None:
    client = new_client(key_for())
    row = write(client, DATA, url=URL).json()["record"]
    response = client.get(ALIAS + row["id"] + "/" + suffix, HTTP_ACCEPT=accept)
    assert response.status_code == 200
    assert response["Content-Type"] == "text/event-stream"
    assert response["Cache-Control"] == "no-store"
    stream = b"".join(_stream_chunks(response))
    assert stream.index(b"event: progress") < stream.index(b"event: completed")
    assert row["id"].encode() in stream


def test_ledger_failure_rolls_back_every_write() -> None:
    client = new_client(key_for())
    with (
        patch("posthog.open_notion_core.feature_api.append_usage_ledger", side_effect=RuntimeError("unavailable")),
        pytest.raises(RuntimeError, match="unavailable"),
    ):
        write(client, DATA, url=URL)
    assert not OpenNotionF20BillingEntitlementState.objects.exists()
    assert not OpenNotionUsageLedger.objects.exists()
    assert not OpenNotionIdempotencyRecord.objects.exists()
    assert write(client, DATA, url=URL).status_code == 201


@pytest.mark.django_db(transaction=True)
def test_concurrent_create() -> None:
    key = key_for()
    barrier = Barrier(2, timeout=15)

    def send(_: int) -> str:
        try:
            client = new_client(key)
            barrier.wait()
            response = write(client, DATA, url=URL)
            assert response.status_code == 201
            return str(response.json()["record"]["id"])
        finally:
            connections.close_all()

    with ThreadPoolExecutor(max_workers=2) as pool:
        assert len(set(pool.map(send, range(2)))) == 1
    assert OpenNotionF20BillingEntitlementState.objects.count() == 1
    assert OpenNotionUsageLedger.objects.count() == 1
    assert OpenNotionIdempotencyRecord.objects.count() == 1


def invoice(number: str, start: int, end: int, price: str = "price_A") -> dict[str, Any]:
    return {
        "object": "event",
        "livemode": False,
        "id": "evt_" + number,
        "created": start,
        "type": "invoice.paid",
        "data": {
            "object": {
                "id": "in_" + number,
                "customer": "cus_A",
                "subscription": "sub_A",
                "amount_paid": 1500,
                "status": "paid",
                "lines": {
                    "has_more": False,
                    "data": [
                        {"price": {"id": price}, "amount": 1500, "period": {"start": start, "end": end}},
                    ],
                },
            }
        },
    }


def deliver(event: dict[str, Any], secret: str, offset: int = 0, tamper: bool = False) -> Any:
    body = json.dumps(event).encode()
    timestamp = int(time.time()) + offset
    mac = hmac.digest(secret.encode(), str(timestamp).encode() + b"." + body, "sha256").hex()
    return APIClient().post(
        WEBHOOK,
        body + (b" " if tamper else b""),
        content_type="application/json",
        HTTP_STRIPE_SIGNATURE=f"t={timestamp},v1={mac}",
    )


def test_plan_change_idempotency_conflict_and_charge_replay(secret: str) -> None:
    now = int(time.time())
    event = invoice("1", now - 10, now + 10_000)
    client = new_client(key_for())
    data = {**DATA, "plan_tier": "pro", "usage_windows": [{"window_id": "jan", "units": 499999}]}
    assert write(client, data, url=ALIAS).status_code == 403
    first = deliver(event, secret)
    assert first.status_code == 200 and deliver(event, secret).json() == first.json()
    duplicate = {**event, "type": "invoice.payment_succeeded", "id": "evt_duplicate"}
    assert deliver(duplicate, secret).json() == first.json()
    assert StripeReceipt.objects.count() == 1
    assert write(new_client(key_for(tenant="18")), data, url=URL).status_code == 403
    record = write(client, data, url=ALIAS)
    assert record.status_code == 201
    assert write(client, data, url=URL).json() == record.json()
    assert write(client, {**data, "plan_tier": "enterprise"}, url=URL).status_code == 409
    more = {**data, "usage_windows": [{"window_id": "feb", "units": 3}]}
    overage = write(client, more, "inc", URL).json()["record"]
    assert overage["cost_usd_micros"] == 50
    assert overage["payload_json"]["cloudevent"]["data"]["overage_amount_usd_micros"] == 50
    assert list(
        OpenNotionUsageLedger.objects.order_by("sequence").values_list("units_consumed", "cost_usd_micros")
    ) == [
        (0, 0),
        (499999, 0),
        (3, 50),
    ]
    event["data"]["object"]["amount_paid"] = 9000
    assert deliver(event, secret).status_code == 409
    assert deliver({**event, "id": "evt_other"}, secret).status_code == 409
    assert OpenNotionUsageLedger.objects.count() == 3


def test_cached_plan_rechecks_receipts_and_expiry(secret: str, django_assert_num_queries: Any) -> None:
    payment = invoice("cached", 100, 200)
    assert deliver(payment, secret).status_code == 200
    assert billing_plan("17", 150) == BillingPlan(tier="pro", period="in_cached")
    with django_assert_num_queries(1):
        assert billing_plan("17", 150) == BillingPlan(tier="pro", period="in_cached")
    assert billing_plan("18", 150).tier == "free"
    assert billing_plan("17", 200).tier == "free"
    cancellation = {
        **payment,
        "id": "evt_same_second",
        "type": "customer.subscription.deleted",
        "created": 150,
        "data": {"object": {"id": "sub_A", "customer": "cus_A", "status": "canceled", "ended_at": 150}},
    }
    assert deliver(cancellation, secret).status_code == 200
    assert billing_plan("17", 150).tier == "free"
    assert billing_plan("17", 149).tier == "pro"


def test_another_projects_invoice_does_not_replace_the_cached_revision(
    secret: str, django_assert_num_queries: Any
) -> None:
    assert deliver(invoice("first", 100, 200), secret).status_code == 200
    first = billing_plan("17", 150)
    other = invoice("second", 100, 200)
    other["data"]["object"]["customer"] = "cus_B"
    assert deliver(other, secret).status_code == 200
    assert billing_plan("18", 150).period == "in_second"
    with django_assert_num_queries(1):
        assert billing_plan("17", 150) == first == BillingPlan(tier="pro", period="in_first")


def test_out_of_order_renewal_proration_and_cancellation(secret: str) -> None:
    assert deliver(invoice("renew", 200, 300), secret).status_code == 200
    assert deliver(invoice("initial", 100, 200), secret).status_code == 200
    upgrade = invoice("upgrade", 225, 300, "price_B")
    obj = upgrade["data"]["object"]
    obj["parent"] = {"subscription_details": {"subscription": obj.pop("subscription")}}
    line = obj["lines"]["data"][0]
    line["pricing"] = {"price_details": {"price": line.pop("price")["id"]}}
    line["parent"] = {"subscription_item_details": {"proration": True}}
    obj["lines"]["data"].insert(0, {"price": {"id": "price_A"}, "amount": -500})
    obj["amount_paid"] = 1000
    assert deliver(upgrade, secret).status_code == 200
    assert active_receipt("17", 99) is None
    renewal = active_receipt("17", 200)
    assert renewal and renewal.source_id == "in_renew"
    paid = active_receipt("17", 225)
    assert paid and paid.tier == "enterprise" and paid.prorated and paid.amount_paid == 1000
    assert active_receipt("17", 300) is None
    cancel = {
        **upgrade,
        "id": "evt_cancel",
        "type": "customer.subscription.deleted",
        "created": 240,
        "data": {"object": {"id": "sub_A", "customer": "cus_A", "status": "canceled", "ended_at": 240}},
    }
    assert deliver(cancel, secret).status_code == 200
    assert deliver(invoice("delayed", 230, 300), secret).status_code == 200
    assert active_receipt("17", 239) is not None
    assert active_receipt("17", 240) is None


def test_signature_and_customer_must_be_verified_before_inbox(secret: str) -> None:
    event = invoice("1", 100, 200)
    assert deliver(event, secret, tamper=True).status_code == 403
    assert deliver(event, secret, offset=-301).status_code == 403
    assert deliver(event, secret, offset=600).status_code == 403
    assert deliver({**event, "livemode": True}, secret).status_code == 400
    assert deliver(invoice("2", 100, 200, "price_unknown"), secret).status_code == 400
    assert deliver(invoice("3", 200, 100), secret).status_code == 400
    event["data"]["object"]["customer"] = "cus_unknown"
    assert deliver(event, secret).status_code == 403
    assert not StripeReceipt.objects.exists()
    assert not OpenNotionUsageLedger.objects.exists()


def test_payment_rollback_is_retryable(secret: str) -> None:
    event = invoice("atomic", 100, 200)
    with (
        patch(
            "posthog.open_notion_core.features.f20_stripe_events.append_usage_ledger",
            side_effect=RuntimeError("unavailable"),
        ),
        pytest.raises(RuntimeError, match="unavailable"),
    ):
        deliver(event, secret)
    assert not StripeReceipt.objects.exists()
    assert not OpenNotionIdempotencyRecord.objects.exists()
    assert deliver(event, secret).status_code == 200


def test_fallback_enforces_quota_and_rejects_invalid_usage() -> None:
    client = new_client(key_for())
    OpenNotionCircuitBreakerState.objects.create(tenant_id="17", service_key="r07-f20-billing", state="open")
    assert write(client, DATA, url=URL).json()["record"]["payload_json"]["fallback_used"]
    assert (
        write(
            client, {"seats_requested": 6, "usage_windows": [{"window_id": "B", "units": 1}]}, "seats", URL
        ).status_code
        == 403
    )
    assert write(client, {"usage_windows": [{"window_id": "B", "units": 9999}]}, "over", URL).status_code == 403
    invalid: list[dict[str, Any]] = [
        {"usage_windows": [{"window_id": "C", "units": True}]},
        {"usage_windows": [{"window_id": "C", "units": -1}]},
        {"usage_windows": DATA["usage_windows"] * 2},
        {"usage_windows": []},
        {"tenant_id": "18"},
        {"schema_version": True},
    ]
    for fields in invalid:
        assert write(client, {**DATA, **fields}, "bad", URL).status_code == 400
    assert OpenNotionUsageLedger.objects.count() == 1


def test_session_requires_csrf_and_rechecks_membership(django_user_model: Any) -> None:
    if django_user_model._meta.label_lower == "posthog.user":
        _, team, user = django_user_model.objects.bootstrap("Billing", "actor@example.com", None)
        user.current_team = team
        user.save(update_fields=["current_team"])
        project = str(team.pk)
    else:
        user = django_user_model.objects.create_user(username="operator")
        project = "17"
    client = Client(enforce_csrf_checks=True)
    client.force_login(user)
    membership = OpenNotionTenantMembership.objects.create(
        tenant_id=project, actor_id=str(user.pk), permissions=["r07:write"]
    )
    token = client.get(URL)["X-CSRFToken"]
    assert client.post(URL, DATA, content_type="application/json", HTTP_IDEMPOTENCY_KEY="1").status_code == 403
    assert (
        client.post(
            URL, DATA, content_type="application/json", HTTP_IDEMPOTENCY_KEY="1", HTTP_X_CSRFTOKEN=token
        ).status_code
        == 201
    )
    membership.delete()
    assert (
        client.post(
            URL, DATA, content_type="application/json", HTTP_IDEMPOTENCY_KEY="1", HTTP_X_CSRFTOKEN=token
        ).status_code
        == 403
    )


@pytest.mark.django_db(transaction=True)
def test_simultaneous_invoice_notifications_share_one_receipt(secret: str) -> None:
    barrier = Barrier(2, timeout=15)

    def send(index: int) -> str:
        try:
            event = {**invoice("race", 100, 200), "id": f"evt_race{index}"}
            barrier.wait()
            response = deliver(event, secret)
            assert response.status_code == 200
            return str(response.json()["receipt"])
        finally:
            connections.close_all()

    with ThreadPoolExecutor(max_workers=2) as pool:
        assert len(set(pool.map(send, range(2)))) == 1
    assert StripeReceipt.objects.count() == 1
    assert OpenNotionUsageLedger.objects.count() == 1
    assert OpenNotionIdempotencyRecord.objects.count() == 2


def test_new_delivery_does_not_revive_a_canceled_subscription(secret: str) -> None:
    now = int(time.time())
    client = new_client(key_for())
    first = invoice("first", now - 60, now + 3600)
    assert deliver(first, secret).status_code == 200
    data = {**DATA, "plan_tier": "pro"}
    assert write(client, data, url=URL).status_code == 201
    cancel = {
        **first,
        "id": "evt_cancel",
        "type": "customer.subscription.deleted",
        "created": now,
        "data": {"object": {"id": "sub_A", "customer": "cus_A", "status": "canceled", "ended_at": now}},
    }
    assert deliver(cancel, secret).status_code == 200
    assert deliver(invoice("late", now - 30, now + 3600), secret).status_code == 200
    more = {**data, "usage_windows": [{"window_id": "after", "units": 1}]}
    assert write(client, more, "next", URL).status_code == 403
    assert write(client, {**more, "plan_tier": "free"}, "next", URL).status_code == 201
    assert OpenNotionF20BillingEntitlementState.objects.count() == 2
