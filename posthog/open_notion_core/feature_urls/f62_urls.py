"""Isolated DRF & roadmap slug routes for R07-F62."""

from __future__ import annotations

from django.urls import re_path

from posthog.open_notion_core.features.f62_shadow_model_pareto_frontier import ShadowModelParetoFrontierView

urlpatterns = [
    re_path(
        r"^api/v2/open_notion/f62/shadow-pareto-frontier/?$", ShadowModelParetoFrontierView.as_view()
    ),  # nosemgrep: api-route-path-underscore
    re_path(
        r"^api/v2/open_notion/f62/shadow-pareto-frontier/(?P<record_id>[^/]+)/?$",
        ShadowModelParetoFrontierView.as_view(),
    ),  # nosemgrep: api-route-path-underscore
    re_path(
        r"^api/v2/open_notion/shadow-model-quality-vs-cost-frontier/?$", ShadowModelParetoFrontierView.as_view()
    ),  # nosemgrep: api-route-path-underscore
    re_path(
        r"^api/v2/open_notion/shadow-model-quality-vs-cost-frontier/(?P<record_id>[^/]+)/?$",
        ShadowModelParetoFrontierView.as_view(),
    ),  # nosemgrep: api-route-path-underscore
]
