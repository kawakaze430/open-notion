"""Isolated DRF & roadmap slug routes for R07-F27."""

from __future__ import annotations

from django.urls import re_path

from posthog.open_notion_core.features.f27_sso_scim_audit_log import SsoScimAuditLogView

urlpatterns = [
    re_path(
        r"^api/v2/open_notion/f27/sso-scim/?$", SsoScimAuditLogView.as_view(), name="r07-f27-list"
    ),  # nosemgrep: api-route-path-underscore
    re_path(
        r"^api/v2/open_notion/f27/sso-scim/(?P<record_id>[^/]+)/?$",
        SsoScimAuditLogView.as_view(),
        name="r07-f27-detail",
    ),
    re_path(
        r"^api/v2/open_notion/sso-saml-oidc-scim-immutable-audit-log/?$",
        SsoScimAuditLogView.as_view(),
        name="r07-f27-slug-list",
    ),
    re_path(
        r"^api/v2/open_notion/sso-saml-oidc-scim-immutable-audit-log/(?P<record_id>[^/]+)/?$",
        SsoScimAuditLogView.as_view(),
        name="r07-f27-slug-detail",
    ),
]
