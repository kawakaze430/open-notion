from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace

import unittest
from unittest.mock import patch

from posthog.open_notion_core import feature_models, feature_urls
from posthog.open_notion_core.feature_urls_registry import discover_feature_urlpatterns


class TestModelDiscovery(unittest.TestCase):
    def test_only_feature_model_files_import_in_order(self) -> None:
        with TemporaryDirectory() as directory:
            root = Path(directory)
            for name in ("f20_models", "f01_models", "f12_urls", "helper_models", "f1_models", "f002_models"):
                (root / f"{name}.py").touch()
            (root / "f02_models").mkdir()
            (root / "f02_models" / "__init__.py").touch()
            self.assertEqual(
                feature_models.model_modules([directory]),
                [
                    "posthog.open_notion_core.feature_models.f01_models",
                    "posthog.open_notion_core.feature_models.f20_models",
                ],
            )


class TestUrlDiscovery(unittest.TestCase):
    def test_only_numbered_feature_files_register_routes_in_order(self) -> None:
        with TemporaryDirectory() as directory, patch.object(feature_urls, "__path__", [directory]):
            root = Path(directory)
            for name in ("f21_urls", "f03_urls", "fallback_urls", "f003_urls", "f1_urls"):
                (root / f"{name}.py").touch()
            (root / "f22_urls").mkdir()
            (root / "f22_urls" / "__init__.py").touch()
            with patch("posthog.open_notion_core.feature_urls_registry.importlib") as loader:
                loader.import_module.side_effect = lambda name: SimpleNamespace(urlpatterns=[name])
                self.assertEqual(
                    discover_feature_urlpatterns(),
                    [
                        "posthog.open_notion_core.feature_urls.f03_urls",
                        "posthog.open_notion_core.feature_urls.f21_urls",
                    ],
                )
