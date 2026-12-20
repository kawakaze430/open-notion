"""Isolated DRF & roadmap slug routes for R07-F29."""

from __future__ import annotations

from django.urls import re_path

from posthog.open_notion_core.features.f29_multilingual_tts_voice import MultilingualTtsVoiceView

urlpatterns = [
    re_path(
        r"^api/v2/open_notion/f29/voice-tts/?$", MultilingualTtsVoiceView.as_view(), name="r07-f29-list"
    ),  # nosemgrep: api-route-path-underscore
    re_path(
        r"^api/v2/open_notion/f29/voice-tts/(?P<record_id>[^/]+)/?$",
        MultilingualTtsVoiceView.as_view(),
        name="r07-f29-detail",
    ),
    re_path(
        r"^api/v2/open_notion/r02-multilingual-tts-r10-voice-command-mode/?$",
        MultilingualTtsVoiceView.as_view(),
        name="r07-f29-slug-list",
    ),
    re_path(
        r"^api/v2/open_notion/r02-multilingual-tts-r10-voice-command-mode/(?P<record_id>[^/]+)/?$",
        MultilingualTtsVoiceView.as_view(),
        name="r07-f29-slug-detail",
    ),
]
