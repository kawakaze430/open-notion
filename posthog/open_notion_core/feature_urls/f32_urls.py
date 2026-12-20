"""Isolated DRF & roadmap slug routes for R07-F32."""

from __future__ import annotations

from django.urls import path

from posthog.open_notion_core.features.f32_sandboxed_plugin_runtime import SandboxedPluginRuntimeView

urlpatterns = [
    path(
        "api/v2/open_notion/f32/plugin-runtime/", SandboxedPluginRuntimeView.as_view()
    ),  # nosemgrep: api-route-path-underscore
    path(
        "api/v2/open_notion/f32/plugin-runtime/<str:record_id>/", SandboxedPluginRuntimeView.as_view()
    ),  # nosemgrep: api-route-path-underscore
    path(
        "api/v2/open_notion/sandboxed-plugin-marketplace-hook-runtime/", SandboxedPluginRuntimeView.as_view()
    ),  # nosemgrep: api-route-path-underscore
    path(
        "api/v2/open_notion/sandboxed-plugin-marketplace-hook-runtime/<str:record_id>/",
        SandboxedPluginRuntimeView.as_view(),
    ),  # nosemgrep: api-route-path-underscore
]
