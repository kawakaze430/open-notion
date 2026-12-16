from __future__ import annotations

from typing import Any

from core.per_tenant.api import DRF_AVAILABLE

urlpatterns: list[Any] = []

if DRF_AVAILABLE:
    from django.urls import re_path

    from core.per_tenant.api import PerTenantFinOpsViewSet

    urlpatterns = [
        re_path(
            r"^$",
            PerTenantFinOpsViewSet.as_view({"get": "list", "post": "create"}),
            name="r07-f03-finops-list-create",
        ),
        re_path(
            r"^healthz/?$",
            PerTenantFinOpsViewSet.as_view({"get": "healthz"}),
            name="r07-f03-finops-healthz",
        ),
        re_path(
            r"^snapshot/?$",
            PerTenantFinOpsViewSet.as_view({"get": "snapshot"}),
            name="r07-f03-finops-snapshot",
        ),
        re_path(
            r"^catchup/?$",
            PerTenantFinOpsViewSet.as_view({"post": "catchup"}),
            name="r07-f03-finops-catchup",
        ),
        re_path(
            r"^(?P<record_id>[^/]+)/transition/?$",
            PerTenantFinOpsViewSet.as_view({"post": "transition"}),
            name="r07-f03-finops-transition",
        ),
        re_path(
            r"^(?P<record_id>[^/]+)/stream/?$",
            PerTenantFinOpsViewSet.as_view({"get": "stream"}),
            name="r07-f03-finops-stream",
        ),
        re_path(
            r"^(?P<record_id>[^/]+)/?$",
            PerTenantFinOpsViewSet.as_view({"get": "retrieve"}),
            name="r07-f03-finops-retrieve",
        ),
    ]
