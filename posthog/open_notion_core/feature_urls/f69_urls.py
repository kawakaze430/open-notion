"""Isolated DRF & roadmap slug routes for R07-F69."""

from __future__ import annotations

from django.urls import re_path

from posthog.open_notion_core.features.f69_wasm_mobile_offline_batch import WasmMobileOfflineBatchView

urlpatterns = [
    re_path(
        r"^api/v2/open_notion/f69/wasm-mobile-offline-batch/?$", WasmMobileOfflineBatchView.as_view()
    ),  # nosemgrep: api-route-path-underscore
    re_path(
        r"^api/v2/open_notion/f69/wasm-mobile-offline-batch/(?P<record_id>[^/]+)/?$",
        WasmMobileOfflineBatchView.as_view(),
    ),  # nosemgrep: api-route-path-underscore
    re_path(
        r"^api/v2/open_notion/rust-wasm-compression-offline-mobile-batch/?$", WasmMobileOfflineBatchView.as_view()
    ),  # nosemgrep: api-route-path-underscore
    re_path(
        r"^api/v2/open_notion/rust-wasm-compression-offline-mobile-batch/(?P<record_id>[^/]+)/?$",
        WasmMobileOfflineBatchView.as_view(),
    ),  # nosemgrep: api-route-path-underscore
]
