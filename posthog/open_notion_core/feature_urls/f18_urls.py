"""Isolated DRF & roadmap slug routes for R07-F18."""

from __future__ import annotations

from django.urls import re_path

from posthog.open_notion_core.features.f18_e2ee_sensitive_vault import ZeroKnowledgeE2eeVaultView

urlpatterns = [
    re_path(
        r"^api/v2/open_notion/f18/e2ee-vault/?$", ZeroKnowledgeE2eeVaultView.as_view(), name="r07-f18-list"
    ),  # nosemgrep: api-route-path-underscore
    re_path(
        r"^api/v2/open_notion/f18/e2ee-vault/(?P<record_id>[^/]+)/?$",
        ZeroKnowledgeE2eeVaultView.as_view(),
        name="r07-f18-detail",
    ),
    re_path(
        r"^api/v2/open_notion/r08-zero-knowledge-e2ee-sensitive-vault-mode/?$",
        ZeroKnowledgeE2eeVaultView.as_view(),
        name="r07-f18-slug-list",
    ),
    re_path(
        r"^api/v2/open_notion/r08-zero-knowledge-e2ee-sensitive-vault-mode/(?P<record_id>[^/]+)/?$",
        ZeroKnowledgeE2eeVaultView.as_view(),
        name="r07-f18-slug-detail",
    ),
]
