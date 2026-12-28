"""Isolated DRF & roadmap slug routes for R07-F25."""

from __future__ import annotations

from django.urls import re_path

from posthog.open_notion_core.features.f25_feature_flags_rollout_sdk import FeatureFlagsRolloutSdkView

urlpatterns = [
    re_path(
        r"^api/v2/open_notion/f25/rollout-flags/?$", FeatureFlagsRolloutSdkView.as_view(), name="r07-f25-list"
    ),  # nosemgrep: api-route-path-underscore
    re_path(
        r"^api/v2/open_notion/f25/rollout-flags/(?P<record_id>[^/]+)/?$",
        FeatureFlagsRolloutSdkView.as_view(),
        name="r07-f25-detail",
    ),
    re_path(
        r"^api/v2/open_notion/r16-feature-flags-controlled-rollout-sdk/?$",
        FeatureFlagsRolloutSdkView.as_view(),
        name="r07-f25-slug-list",
    ),
    re_path(
        r"^api/v2/open_notion/r16-feature-flags-controlled-rollout-sdk/(?P<record_id>[^/]+)/?$",
        FeatureFlagsRolloutSdkView.as_view(),
        name="r07-f25-slug-detail",
    ),
]
