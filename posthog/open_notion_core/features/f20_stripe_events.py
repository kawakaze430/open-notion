"""Test-mode Stripe inbox. Only a configured customer and a paid price can confer access."""

from __future__ import annotations

import os
import re
import json
import time
from typing import Any

from django.db import transaction
from django.db.models import Subquery

import stripe
from rest_framework.parsers import JSONParser
from rest_framework.permissions import BasePermission
from rest_framework.request import Request
from rest_framework.response import Response
from rest_framework.views import APIView

from posthog.open_notion_core.auth_guard import (
    AuthGuardError,
    _lock_scope,
    append_usage_ledger,
    check_idempotency,
    error_response,
    no_store_response,
    save_idempotency,
)
from posthog.open_notion_core.feature_models.f20_models import StripeReceipt

ROUTE = "R07-F20:stripe:test"
PROVIDER = "stripe-test"


def _mapping(name: str) -> dict[str, str]:
    try:
        values = json.loads(os.environ.get(name, "{}"))
    except ValueError:
        values = None
    if not isinstance(values, dict) or not values or not all(isinstance(v, str) for v in values.values()):
        raise AuthGuardError(503, "stripe_unconfigured", "Billing configuration is unavailable.")
    return values


def _object(value: object) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise ValueError("Object required.")
    return value


def _identifier(value: object, prefix: str) -> str:
    if not isinstance(value, str) or len(value) > 128 or not re.fullmatch(prefix + r"_[a-zA-Z0-9_]+", value):
        raise ValueError("Invalid identifier.")
    return value


def _number(value: object) -> int:
    if type(value) is not int or not 0 <= value < 2**63:
        raise ValueError("Expected a non-negative integer.")
    return value


def _invoice(invoice: dict[str, Any]) -> dict[str, Any]:
    lines = _object(invoice.get("lines"))
    if invoice.get("status") != "paid" or lines.get("has_more") is not False or not isinstance(lines.get("data"), list):
        raise ValueError("Incomplete payment.")
    prices = _mapping("OPEN_NOTION_STRIPE_PRICES")
    candidates = []
    for item in lines["data"]:
        line = _object(item)
        amount = line.get("amount")
        if type(amount) is not int:
            raise ValueError("Expected minor units.")
        if amount < 0:
            continue
        price = line.get("price")
        if isinstance(price, dict):
            price_id = price.get("id")
        else:
            pricing = _object(line.get("pricing", {}))
            price_id = _object(pricing.get("price_details", {})).get("price")
        if isinstance(price_id, str) and prices.get(price_id) in ("pro", "enterprise"):
            candidates.append((line, prices[price_id]))
    if len(candidates) != 1:
        raise ValueError("Expected one mapped subscription price.")
    selected, tier = candidates[0]
    period = _object(selected.get("period"))
    start, end = _number(period.get("start")), _number(period.get("end"))
    if start >= end:
        raise ValueError("Invalid billing period.")
    subscription = invoice.get("subscription")
    if subscription is None:
        subscription = _object(_object(invoice.get("parent")).get("subscription_details")).get("subscription")
    details = _object(_object(selected.get("parent") or {}).get("subscription_item_details") or {})
    prorated = selected.get("proration", details.get("proration", False))
    if type(prorated) is not bool:
        raise ValueError("Invalid proration.")
    return {
        "source_id": _identifier(invoice.get("id"), "in"),
        "subscription_id": _identifier(subscription, "sub"),
        "tier": tier,
        "starts_at": start,
        "ends_at": end,
        "prorated": prorated,
        "amount_paid": _number(invoice.get("amount_paid")),
    }


def normalize(event: dict[str, Any]) -> tuple[str, dict[str, Any]]:
    if event.get("livemode") is not False or event.get("object") != "event":
        raise ValueError("Only test events are accepted.")
    obj = _object(_object(event.get("data")).get("object"))
    customer = _identifier(obj.get("customer"), "cus")
    tenant = _mapping("OPEN_NOTION_STRIPE_CUSTOMERS").get(customer)
    if not tenant or not re.fullmatch(r"[1-9][0-9]{0,17}", tenant):
        raise AuthGuardError(403, "unknown_customer", "Unmapped Stripe customer.")
    if event["type"] == "customer.subscription.deleted":
        subscription = _identifier(obj.get("id"), "sub")
        if obj.get("status") != "canceled":
            raise ValueError("Expected cancellation.")
        fields: dict[str, Any] = {
            "source_id": subscription,
            "subscription_id": subscription,
            "tier": "free",
            "starts_at": _number(obj.get("ended_at")),
            "ends_at": None,
            "amount_paid": 0,
            "prorated": False,
        }
    else:
        fields = _invoice(obj)
    return tenant, fields


def active_receipt(tenant: str, now: int) -> StripeReceipt | None:
    receipts = StripeReceipt.objects.filter(tenant_id=tenant, starts_at__lte=now)
    cancelled = receipts.filter(ends_at__isnull=True).values("subscription_id")
    return (
        receipts.filter(ends_at__gt=now)
        .exclude(subscription_id__in=Subquery(cancelled))
        .order_by("-starts_at", "-created", "-event_id")
        .first()
    )


@transaction.atomic
def accept_event(event: dict[str, Any]) -> dict[str, Any]:
    tenant, fields = normalize(event)
    key = _identifier(event.get("id"), "evt")
    created = _number(event.get("created"))
    _lock_scope(ROUTE, key)
    _lock_scope("R07-F20", tenant)
    previous = check_idempotency(tenant, PROVIDER, ROUTE, key, event)
    if previous:
        return previous[1]
    if StripeReceipt.objects.filter(event_id=key).exists():
        raise AuthGuardError(409, "event_conflict", "Event already recorded.")
    receipt, inserted = StripeReceipt.objects.get_or_create(
        tenant_id=tenant, source_id=fields["source_id"], defaults={**fields, "event_id": key, "created": created}
    )
    if any(getattr(receipt, name) != value for name, value in fields.items()):
        raise AuthGuardError(409, "payment_conflict", "Payment already recorded with different details.")
    if inserted:
        # Stripe settled the invoice. Only usage submissions can add metered costs.
        append_usage_ledger(
            tenant_id=tenant,
            actor_id=PROVIDER,
            feature_id="R07-F20",
            resource_id=receipt.event_id,
            units_consumed=0,
            cost_usd_micros=0,
        )
    body = {"received": True, "receipt": receipt.event_id}
    save_idempotency(tenant, PROVIDER, ROUTE, key, event, 200, body)
    return body


def verify_stripe_webhook_signature(payload_str: str, header_value: str, tolerance_sec: int = 300) -> bool:
    secrets = [s.strip() for s in os.environ.get("OPEN_NOTION_STRIPE_WEBHOOK_SECRETS", "").split(",") if s.strip()]
    if not secrets or not header_value.isascii():
        return False
    timestamps = [part[2:] for part in header_value.split(",") if part.startswith("t=")]
    if len(timestamps) != 1 or not re.fullmatch(r"[0-9]{1,12}", timestamps[0]):
        return False
    if abs(int(time.time()) - int(timestamps[0])) > tolerance_sec:
        return False
    for secret in secrets:
        if not secret.startswith("whsec_") or len(secret) < 32:
            continue
        try:
            if stripe.WebhookSignature.verify_header(payload_str, header_value, secret, tolerance=tolerance_sec):
                return True
        except stripe.SignatureVerificationError:
            continue
    return False


class StripeSignature(BasePermission):
    def has_permission(self, request: Request, view: APIView) -> bool:
        body = request.body
        if len(body) > 1024 * 1024:
            return False
        try:
            return verify_stripe_webhook_signature(body.decode("utf-8"), request.headers.get("Stripe-Signature", ""))
        except UnicodeDecodeError:
            return False


class StripeTestWebhook(APIView):
    authentication_classes = []
    permission_classes = [StripeSignature]
    parser_classes = [JSONParser]

    def post(self, request: Request) -> Response:
        try:
            event = _object(request.data)
            if event.get("type") not in ("invoice.paid", "invoice.payment_succeeded", "customer.subscription.deleted"):
                return no_store_response({"ignored": True})
            return no_store_response(accept_event(event))
        except AuthGuardError as exc:
            return error_response(exc)
        except (ValueError, RecursionError):
            return error_response(AuthGuardError(400, "invalid_stripe_event", "Invalid Stripe test event."))
