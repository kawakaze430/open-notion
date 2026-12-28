"""Isolated DRF & roadmap slug routes for R07-F65."""

from __future__ import annotations

from django.urls import re_path

from posthog.open_notion_core.features.f65_saas_shelfware_detector import SaasShelfwareDetectorView

urlpatterns = [
    re_path(
        r"^api/v2/open_notion/f65/saas-shelfware-detector/?$", SaasShelfwareDetectorView.as_view()
    ),  # nosemgrep: api-route-path-underscore
    re_path(
        r"^api/v2/open_notion/f65/saas-shelfware-detector/(?P<record_id>[^/]+)/?$", SaasShelfwareDetectorView.as_view()
    ),  # nosemgrep: api-route-path-underscore
    re_path(
        r"^api/v2/open_notion/saas-feature-adoption-shelfware-detector/?$", SaasShelfwareDetectorView.as_view()
    ),  # nosemgrep: api-route-path-underscore
    re_path(
        r"^api/v2/open_notion/saas-feature-adoption-shelfware-detector/(?P<record_id>[^/]+)/?$",
        SaasShelfwareDetectorView.as_view(),
    ),  # nosemgrep: api-route-path-underscore
]
