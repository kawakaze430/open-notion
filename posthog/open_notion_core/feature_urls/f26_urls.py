"""Isolated DRF & roadmap slug routes for R07-F26."""

from __future__ import annotations

from django.urls import re_path

from posthog.open_notion_core.features.f26_branded_email_edge import BrandedEmailEdgeView

urlpatterns = [
    re_path(
        r"^api/v2/open_notion/f26/email-edge/?$", BrandedEmailEdgeView.as_view(), name="r07-f26-list"
    ),  # nosemgrep: api-route-path-underscore
    re_path(
        r"^api/v2/open_notion/f26/email-edge/(?P<record_id>[^/]+)/?$",
        BrandedEmailEdgeView.as_view(),
        name="r07-f26-detail",
    ),
    re_path(
        r"^api/v2/open_notion/r25-branded-email-edge-inbound-reply-pipe/?$",
        BrandedEmailEdgeView.as_view(),
        name="r07-f26-slug-list",
    ),
    re_path(
        r"^api/v2/open_notion/r25-branded-email-edge-inbound-reply-pipe/(?P<record_id>[^/]+)/?$",
        BrandedEmailEdgeView.as_view(),
        name="r07-f26-slug-detail",
    ),
]
