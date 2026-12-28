from importlib import import_module

from django.apps import AppConfig

from posthog.open_notion_core import feature_models


class OpenNotionCoreConfig(AppConfig):
    name = "posthog.open_notion_core"
    verbose_name = "Open Notion"
    default_auto_field = "django.db.models.BigAutoField"

    def import_models(self) -> None:
        super().import_models()
        # Migration and type checks build the app registry without loading the URL configuration.
        for name in feature_models.model_modules(feature_models.__path__):
            import_module(name)
