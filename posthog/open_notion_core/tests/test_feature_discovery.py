from pathlib import Path
from tempfile import TemporaryDirectory

import unittest

from posthog.open_notion_core import feature_models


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
