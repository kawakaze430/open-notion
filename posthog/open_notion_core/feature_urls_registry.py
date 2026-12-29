"""Zero-collision dynamic URL registry for isolated Open-Notion feature modules."""

from __future__ import annotations

import re
import pkgutil
import importlib
from typing import Any

from django.urls import path

from posthog.open_notion_core import feature_urls
from posthog.open_notion_core.usage_views import UsageViews


def discover_feature_urlpatterns() -> list[Any]:
    """Import every present fXX_urls module under feature_urls/ and aggregate urlpatterns."""
    patterns: list[Any] = []
    for mod_info in sorted(pkgutil.iter_modules(feature_urls.__path__), key=lambda m: m.name):
        if not mod_info.ispkg and re.fullmatch(r"f[0-9]{2}_urls", mod_info.name):
            module = importlib.import_module(f"posthog.open_notion_core.feature_urls.{mod_info.name}")
            patterns.extend(module.urlpatterns)
    return patterns


urlpatterns: list[Any] = [
    path(
        "api/v2/open-notion/projects/<int:project_id>/usage-views/",
        UsageViews.as_view(),
        name="open-notion-usage-views",
    ),
    path(
        "api/v2/open-notion/projects/<int:project_id>/usage-views/<uuid:record_id>/",
        UsageViews.as_view(),
        name="open-notion-usage-view",
    ),
    *discover_feature_urlpatterns(),
]
