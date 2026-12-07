"""Load config.yaml from the repo root."""

from functools import cache
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]


@cache
def load_config() -> dict:
    return yaml.safe_load((ROOT / "config.yaml").read_text())
