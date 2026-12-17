from __future__ import annotations

from typing import Any

from core.zero_pii.api import DRF_AVAILABLE

urlpatterns: list[Any] = []

if DRF_AVAILABLE:
    from django.urls import path

    from core.zero_pii.api import ZeroPiiEdgeScrubbingViewSet

    urlpatterns = [
        path(
            "",
            ZeroPiiEdgeScrubbingViewSet.as_view({"get": "list", "post": "create"}),
            name="zero-pii-edge-ingress-scrubbing-list",
        ),
        path(
            "healthz/",
            ZeroPiiEdgeScrubbingViewSet.as_view({"get": "healthz"}),
            name="zero-pii-edge-ingress-scrubbing-healthz",
        ),
        path(
            "<str:pk>/",
            ZeroPiiEdgeScrubbingViewSet.as_view({"get": "retrieve"}),
            name="zero-pii-edge-ingress-scrubbing-detail",
        ),
    ]
