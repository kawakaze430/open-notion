"""Isolated DRF & roadmap slug routes for R07-F16."""

from __future__ import annotations

from django.urls import re_path

from posthog.open_notion_core.features.f16_frozen_openapi_grpc_sdks import FrozenOpenApiGrpcSdksView

urlpatterns = [
    re_path(
        r"^api/v2/open_notion/f16/sdk-contracts/?$", FrozenOpenApiGrpcSdksView.as_view(), name="r07-f16-list"
    ),  # nosemgrep: api-route-path-underscore
    re_path(
        r"^api/v2/open_notion/f16/sdk-contracts/(?P<record_id>[^/]+)/?$",
        FrozenOpenApiGrpcSdksView.as_view(),
        name="r07-f16-detail",
    ),
    re_path(
        r"^api/v2/open_notion/frozen-v1-0-openapi-grpc-typed-client-sdks/?$",
        FrozenOpenApiGrpcSdksView.as_view(),
        name="r07-f16-slug-list",
    ),
    re_path(
        r"^api/v2/open_notion/frozen-v1-0-openapi-grpc-typed-client-sdks/(?P<record_id>[^/]+)/?$",
        FrozenOpenApiGrpcSdksView.as_view(),
        name="r07-f16-slug-detail",
    ),
]
