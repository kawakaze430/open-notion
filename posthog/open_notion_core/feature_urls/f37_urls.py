"""Isolated DRF & roadmap slug routes for R07-F37."""

from __future__ import annotations

from django.urls import path

from posthog.open_notion_core.features.f37_federated_data_marketplace import FederatedDataMarketplaceView

urlpatterns = [
    path(
        "api/v2/open_notion/f37/federated-marketplace/", FederatedDataMarketplaceView.as_view()
    ),  # nosemgrep: api-route-path-underscore
    path(
        "api/v2/open_notion/f37/federated-marketplace/<str:record_id>/", FederatedDataMarketplaceView.as_view()
    ),  # nosemgrep: api-route-path-underscore
    path(
        "api/v2/open_notion/cross-org-federated-sharing-data-marketplace/", FederatedDataMarketplaceView.as_view()
    ),  # nosemgrep: api-route-path-underscore
    path(
        "api/v2/open_notion/cross-org-federated-sharing-data-marketplace/<str:record_id>/",
        FederatedDataMarketplaceView.as_view(),
    ),  # nosemgrep: api-route-path-underscore
]
