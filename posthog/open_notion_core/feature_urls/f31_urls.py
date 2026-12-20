"""Isolated DRF & roadmap slug routes for R07-F31."""

from __future__ import annotations

from django.urls import path

from posthog.open_notion_core.features.f31_sovereign_docker_helm import SovereignDockerHelmBundleView

urlpatterns = [
    path(
        "api/v2/open_notion/f31/sovereign-bundle/", SovereignDockerHelmBundleView.as_view()
    ),  # nosemgrep: api-route-path-underscore
    path(
        "api/v2/open_notion/f31/sovereign-bundle/<str:record_id>/", SovereignDockerHelmBundleView.as_view()
    ),  # nosemgrep: api-route-path-underscore
    path(
        "api/v2/open_notion/air-gapped-sovereign-docker-helm-bundle/", SovereignDockerHelmBundleView.as_view()
    ),  # nosemgrep: api-route-path-underscore
    path(
        "api/v2/open_notion/air-gapped-sovereign-docker-helm-bundle/<str:record_id>/",
        SovereignDockerHelmBundleView.as_view(),
    ),  # nosemgrep: api-route-path-underscore
]
