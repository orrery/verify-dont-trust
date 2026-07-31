"""Official test vectors, as data files with their provenance recorded.

Each JSON file names the specification it came from and the URL it was
transcribed from. Nothing in this directory was produced by this project's own
code. That would make it a record of what we do rather than a check on it.that would make it a record of what we do rather than a check on it.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

VECTORS_DIRECTORY = Path(__file__).parent


def load(name: str) -> dict[str, Any]:
    """Load a vector file by stem, e.g. ``load("bip39_english")``."""
    path = VECTORS_DIRECTORY / f"{name}.json"
    if not path.is_file():
        available = ", ".join(sorted(p.stem for p in VECTORS_DIRECTORY.glob("*.json")))
        raise FileNotFoundError(f"no vector file {name!r}; available: {available}")
    return json.loads(path.read_text(encoding="utf-8"))
