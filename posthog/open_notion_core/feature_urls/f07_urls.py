"""Isolated DRF & roadmap slug routes for R07-F07."""

from __future__ import annotations

from django.urls import re_path

from posthog.open_notion_core.features.f07_zero_pii_scrubbing import ZeroPiiEdgeIngressScrubbingView

urlpatterns = [
    re_path(
        r"^api/v2/open_notion/f07/pii-scrubbing/?$", ZeroPiiEdgeIngressScrubbingView.as_view(), name="r07-f07-list"
    ),
    re_path(
        r"^api/v2/open_notion/f07/pii-scrubbing/(?P<record_id>[^/]+)/?$",
        ZeroPiiEdgeIngressScrubbingView.as_view(),
        name="r07-f07-detail",
    ),
    re_path(
        r"^api/v2/open_notion/zero-pii-edge-ingress-scrubbing/?$",
        ZeroPiiEdgeIngressScrubbingView.as_view(),
        name="r07-f07-slug-list",
    ),
    re_path(
        r"^api/v2/open_notion/zero-pii-edge-ingress-scrubbing/(?P<record_id>[^/]+)/?$",
        ZeroPiiEdgeIngressScrubbingView.as_view(),
        name="r07-f07-slug-detail",
    ),
]
