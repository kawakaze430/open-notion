"""Discover per-feature model modules during Django application setup."""

import re
import pkgutil
from collections.abc import Sequence


def model_modules(paths: Sequence[str]) -> list[str]:
    return sorted(
        f"{__name__}.{module.name}"
        for module in pkgutil.iter_modules(paths)
        if not module.ispkg and re.fullmatch(r"f[0-9]{2}_models", module.name)
    )
