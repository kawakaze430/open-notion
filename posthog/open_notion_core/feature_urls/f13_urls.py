"""Isolated DRF & roadmap slug routes for R07-F13."""

from __future__ import annotations

from django.urls import re_path

from posthog.open_notion_core.features.f13_cloudevents_workflow_bridge import R03CloudEventsDurableWorkflowBridgeView

urlpatterns = [
    re_path(
        r"^api/v2/open_notion/f13/cloudevents-bridge/?$",
        R03CloudEventsDurableWorkflowBridgeView.as_view(),
        name="r07-f13-list",
    ),
    re_path(
        r"^api/v2/open_notion/f13/cloudevents-bridge/(?P<record_id>[^/]+)/?$",
        R03CloudEventsDurableWorkflowBridgeView.as_view(),
        name="r07-f13-detail",
    ),
    re_path(
        r"^api/v2/open_notion/r03-cloudevents-durable-workflow-bridge/?$",
        R03CloudEventsDurableWorkflowBridgeView.as_view(),
        name="r07-f13-slug-list",
    ),
    re_path(
        r"^api/v2/open_notion/r03-cloudevents-durable-workflow-bridge/(?P<record_id>[^/]+)/?$",
        R03CloudEventsDurableWorkflowBridgeView.as_view(),
        name="r07-f13-slug-detail",
    ),
]
