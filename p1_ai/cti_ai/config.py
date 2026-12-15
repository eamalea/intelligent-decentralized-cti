"""Central configuration (paths, limits, thresholds).

Values can be overridden with environment variables prefixed ``CTI_AI_``
(see ``.env.example``). No secrets are required by P1.
"""
from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path

PACKAGE_DIR = Path(__file__).resolve().parent
P1_ROOT = PACKAGE_DIR.parent


def _env_path(name: str, default: Path) -> Path:
    val = os.environ.get(name)
    return Path(val).resolve() if val else default


def _env_float(name: str, default: float) -> float:
    try:
        return float(os.environ.get(name, default))
    except ValueError:
        return default


def _env_int(name: str, default: int) -> int:
    try:
        return int(os.environ.get(name, default))
    except ValueError:
        return default


@dataclass(frozen=True)
class Settings:
    data_dir: Path = field(default_factory=lambda: _env_path("CTI_AI_DATA_DIR", P1_ROOT / "data"))
    models_dir: Path = field(default_factory=lambda: _env_path("CTI_AI_MODELS_DIR", P1_ROOT / "models"))
    reports_dir: Path = field(default_factory=lambda: _env_path("CTI_AI_REPORTS_DIR", P1_ROOT / "reports"))
    attack_dir: Path = field(
        default_factory=lambda: _env_path("CTI_AI_ATTACK_DIR", P1_ROOT / "data" / "raw" / "mitre")
    )
    attack_version: str = field(default_factory=lambda: os.environ.get("CTI_AI_ATTACK_VERSION", "20.1"))

    # --- input limits (security) -------------------------------------------------
    max_report_chars: int = field(default_factory=lambda: _env_int("CTI_AI_MAX_REPORT_CHARS", 2_000_000))
    max_file_bytes: int = field(default_factory=lambda: _env_int("CTI_AI_MAX_FILE_BYTES", 10_000_000))
    classifier_max_chars: int = field(default_factory=lambda: _env_int("CTI_AI_CLASSIFIER_MAX_CHARS", 100_000))

    # --- decision thresholds -----------------------------------------------------
    # below this top-probability the report is returned as "uncertain"
    min_classification_confidence: float = field(
        default_factory=lambda: _env_float("CTI_AI_MIN_CONFIDENCE", 0.45)
    )
    # minimum margin between first and second class probability
    min_classification_margin: float = field(default_factory=lambda: _env_float("CTI_AI_MIN_MARGIN", 0.10))
    ioc_min_confidence: float = field(default_factory=lambda: _env_float("CTI_AI_IOC_MIN_CONFIDENCE", 0.5))
    mitre_top_k: int = field(default_factory=lambda: _env_int("CTI_AI_MITRE_TOP_K", 10))


def get_settings() -> Settings:
    return Settings()
