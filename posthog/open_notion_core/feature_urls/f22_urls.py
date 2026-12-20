"""Isolated DRF & roadmap slug routes for R07-F22."""

from __future__ import annotations

from django.urls import re_path

from posthog.open_notion_core.features.f22_crdt_multiplayer_presence import CrdtMultiplayerPresenceView

urlpatterns = [
    re_path(
        r"^api/v2/open_notion/f22/crdt-snapshots/?$", CrdtMultiplayerPresenceView.as_view(), name="r07-f22-list"
    ),  # nosemgrep: api-route-path-underscore
    re_path(
        r"^api/v2/open_notion/f22/crdt-snapshots/(?P<record_id>[^/]+)/?$",
        CrdtMultiplayerPresenceView.as_view(),
        name="r07-f22-detail",
    ),
    re_path(
        r"^api/v2/open_notion/r11-crdt-multiplayer-co-editing-presence/?$",
        CrdtMultiplayerPresenceView.as_view(),
        name="r07-f22-slug-list",
    ),
    re_path(
        r"^api/v2/open_notion/r11-crdt-multiplayer-co-editing-presence/(?P<record_id>[^/]+)/?$",
        CrdtMultiplayerPresenceView.as_view(),
        name="r07-f22-slug-detail",
    ),
]
