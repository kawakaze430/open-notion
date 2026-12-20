"""Isolated DRF & roadmap slug routes for R07-F63."""

from __future__ import annotations

from django.urls import re_path

from posthog.open_notion_core.features.f63_voice_agent_mos_synchronizer import VoiceAgentMosSynchronizerView

urlpatterns = [
    re_path(
        r"^api/v2/open_notion/f63/voice-mos-sync/?$", VoiceAgentMosSynchronizerView.as_view()
    ),  # nosemgrep: api-route-path-underscore
    re_path(
        r"^api/v2/open_notion/f63/voice-mos-sync/(?P<record_id>[^/]+)/?$", VoiceAgentMosSynchronizerView.as_view()
    ),  # nosemgrep: api-route-path-underscore
    re_path(
        r"^api/v2/open_notion/voice-agent-interruption-mos-synchronizer/?$", VoiceAgentMosSynchronizerView.as_view()
    ),  # nosemgrep: api-route-path-underscore
    re_path(
        r"^api/v2/open_notion/voice-agent-interruption-mos-synchronizer/(?P<record_id>[^/]+)/?$",
        VoiceAgentMosSynchronizerView.as_view(),
    ),  # nosemgrep: api-route-path-underscore
]
