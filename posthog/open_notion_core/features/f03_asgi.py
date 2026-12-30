"""Entrypoint for an ASGI server with DJANGO_SETTINGS_MODULE configured."""

import django
from django.utils.module_loading import import_string

django.setup()
application = import_string("posthog.open_notion_core.features.f03_socket.application")
