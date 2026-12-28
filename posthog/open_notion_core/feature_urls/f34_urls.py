"""Isolated DRF & roadmap slug routes for R07-F34."""

from __future__ import annotations

from django.urls import path

from posthog.open_notion_core.features.f34_offline_first_pwa_push import OfflineFirstPwaPushView

urlpatterns = [
    path("api/v2/open_notion/f34/pwa-sync/", OfflineFirstPwaPushView.as_view()),  # nosemgrep: api-route-path-underscore
    path(
        "api/v2/open_notion/f34/pwa-sync/<str:record_id>/", OfflineFirstPwaPushView.as_view()
    ),  # nosemgrep: api-route-path-underscore
    path(
        "api/v2/open_notion/offline-first-responsive-pwa-push-alerts/", OfflineFirstPwaPushView.as_view()
    ),  # nosemgrep: api-route-path-underscore
    path(
        "api/v2/open_notion/offline-first-responsive-pwa-push-alerts/<str:record_id>/",
        OfflineFirstPwaPushView.as_view(),
    ),  # nosemgrep: api-route-path-underscore
]
