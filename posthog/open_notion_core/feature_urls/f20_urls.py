"""Isolated DRF & roadmap slug routes for R07-F20."""

from __future__ import annotations

from django.urls import re_path

from posthog.open_notion_core.features.f20_stripe_events import StripeTestWebhook
from posthog.open_notion_core.features.f20_stripe_usage_billing import StripeUsageSelfServeBillingView

urlpatterns = [
    re_path(r"^api/v2/open_notion/f20/stripe-billing/webhook/?$", StripeTestWebhook.as_view(), name="r07-f20-webhook"),
    re_path(
        r"^api/v2/open_notion/f20/stripe-billing/?$",
        StripeUsageSelfServeBillingView.as_view(),
        name="r07-f20-list",
    ),
    re_path(
        r"^api/v2/open_notion/f20/stripe-billing/(?P<record_id>[^/]+)/?$",
        StripeUsageSelfServeBillingView.as_view(),
        name="r07-f20-detail",
    ),
    re_path(
        r"^api/v2/open_notion/stripe-usage-metering-self-serve-billing/?$",
        StripeUsageSelfServeBillingView.as_view(),
        name="r07-f20-slug-list",
    ),
    re_path(
        r"^api/v2/open_notion/stripe-usage-metering-self-serve-billing/(?P<record_id>[^/]+)/?$",
        StripeUsageSelfServeBillingView.as_view(),
        name="r07-f20-slug-detail",
    ),
]
