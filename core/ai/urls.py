from __future__ import annotations

from typing import Any

from core.ai.api import DRF_AVAILABLE

app_name = "ai_session_replay_frustration_summary"

urlpatterns: list[Any] = []

if DRF_AVAILABLE:
    from django.urls import path

    from core.ai.api import AISessionReplayFrustrationViewSet

    _list_create_view = AISessionReplayFrustrationViewSet.as_view({"get": "list", "post": "create"})
    _check_view = AISessionReplayFrustrationViewSet.as_view({"post": "check"})
    _healthz_view = AISessionReplayFrustrationViewSet.as_view({"get": "healthz"})
    _detail_view = AISessionReplayFrustrationViewSet.as_view({"get": "retrieve"})

    urlpatterns = [
        path("", _list_create_view, name="frustration-summary-list-create"),
        path("check/", _check_view, name="frustration-summary-check"),
        path("healthz/", _healthz_view, name="frustration-summary-healthz"),
        path("<str:pk>/", _detail_view, name="frustration-summary-detail"),
    ]
