"""Input-safety controls for P1.

Principles
----------
* A CTI report is **data, never instructions**. P1 never executes, evaluates,
  renders or follows anything contained in a report. No component of P1 sends
  report content to an LLM, a shell, a database or the network.
* Suspicious content (prompt-injection phrases, active HTML/JS, control
  characters) is *flagged* in ``analysis_metadata.security_flags`` so that
  downstream consumers (e.g. a P4 user interface) can escape/handle it.
* Size limits protect against resource exhaustion.
* Files are only read from an allow-listed set of text formats, without
  following symlinks, and with a byte limit.
* Serialized models are only loaded from the trusted ``models/`` directory and
  are verified against a SHA-256 manifest before un-pickling.
"""
from __future__ import annotations

import hashlib
import json
import re
import unicodedata
from dataclasses import dataclass, field
from pathlib import Path

from .config import get_settings


class InvalidInputError(ValueError):
    """Raised for inputs P1 refuses to analyse (wrong type, empty, too large...)."""


class UnsafeFileError(InvalidInputError):
    """Raised when a file path/extension/content is not acceptable."""


class ModelIntegrityError(RuntimeError):
    """Raised when a serialized model does not match its recorded SHA-256."""


# zero-width / bidi characters are a known trick to break IOC regexes or hide text
_INVISIBLE = re.compile("[​‌‍⁠﻿‪-‮⁦-⁩­]")
_CONTROL = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")

_INJECTION_PATTERNS = [
    (re.compile(r"\bignore (all |any )?(the )?(previous|prior|above) (instructions|prompts?)", re.I), "prompt_injection_phrase"),
    (re.compile(r"\b(disregard|forget) (all |your )?(previous |prior )?(instructions|rules)", re.I), "prompt_injection_phrase"),
    (re.compile(r"\byou are now (a|an|in)\b", re.I), "prompt_injection_phrase"),
    (re.compile(r"\b(system|developer) prompt\b", re.I), "prompt_injection_phrase"),
    (re.compile(r"<\s*script\b", re.I), "active_html_script"),
    (re.compile(r"\bjavascript:\s*\S", re.I), "javascript_uri"),
    (re.compile(r"<\s*iframe\b", re.I), "active_html_iframe"),
    (re.compile(r"\bon(load|error|click)\s*=", re.I), "html_event_handler"),
    (re.compile(r"\{\{.*?\}\}|\{%.*?%\}", re.S), "template_syntax"),
]

ALLOWED_FILE_SUFFIXES = {".txt", ".md", ".json", ".jsonl", ".csv", ".html", ".htm", ".log"}


@dataclass
class SanitizedText:
    text: str
    original_length: int
    truncated: bool = False
    removed_invisible_chars: int = 0
    removed_control_chars: int = 0
    security_flags: list[str] = field(default_factory=list)


def sanitize_report_text(text: object, max_chars: int | None = None) -> SanitizedText:
    """Validate and normalise raw report text.

    * rejects non-strings and empty / whitespace-only reports;
    * removes control and zero-width characters (they are counted & flagged);
    * applies Unicode NFC normalisation (NFKC would silently rewrite characters
      such as full-width dots — those are handled explicitly by the IOC engine);
    * truncates to ``max_chars`` (flagged, never silent).
    """
    if not isinstance(text, str):
        raise InvalidInputError(f"report text must be a str, got {type(text).__name__}")
    max_chars = max_chars or get_settings().max_report_chars
    original_length = len(text)
    if not text.strip():
        raise InvalidInputError("report text is empty")

    flags: list[str] = []
    truncated = False
    if len(text) > max_chars:
        text = text[:max_chars]
        truncated = True
        flags.append("truncated_to_max_chars")

    n_invisible = len(_INVISIBLE.findall(text))
    if n_invisible:
        text = _INVISIBLE.sub("", text)
        flags.append("invisible_unicode_removed")
    n_control = len(_CONTROL.findall(text))
    if n_control:
        text = _CONTROL.sub(" ", text)
        flags.append("control_chars_removed")
    text = unicodedata.normalize("NFC", text)

    for rx, flag in _INJECTION_PATTERNS:
        if flag not in flags and rx.search(text):
            flags.append(flag)

    if not text.strip():
        raise InvalidInputError("report text is empty after sanitisation")
    return SanitizedText(text, original_length, truncated, n_invisible, n_control, flags)


def validate_report_id(report_id: object) -> str:
    if report_id is None:
        return ""
    if not isinstance(report_id, str):
        raise InvalidInputError("report_id must be a string")
    if len(report_id) > 256 or not re.fullmatch(r"[A-Za-z0-9._:\-]*", report_id):
        raise InvalidInputError("report_id must match [A-Za-z0-9._:-]{0,256}")
    return report_id


def safe_read_text_file(path: str | Path, base_dir: str | Path | None = None,
                        max_bytes: int | None = None) -> str:
    """Read a report file defensively (allow-listed text formats only)."""
    max_bytes = max_bytes or get_settings().max_file_bytes
    p = Path(path)
    if p.is_symlink():
        raise UnsafeFileError("symbolic links are not accepted")
    rp = p.resolve()
    if base_dir is not None:
        base = Path(base_dir).resolve()
        if base != rp and base not in rp.parents:
            raise UnsafeFileError("path escapes the allowed base directory")
    if rp.suffix.lower() not in ALLOWED_FILE_SUFFIXES:
        raise UnsafeFileError(f"file type {rp.suffix!r} is not accepted (allowed: {sorted(ALLOWED_FILE_SUFFIXES)})")
    if not rp.is_file():
        raise UnsafeFileError("not a regular file")
    size = rp.stat().st_size
    if size > max_bytes:
        raise UnsafeFileError(f"file too large ({size} bytes > {max_bytes})")
    data = rp.read_bytes()
    if b"\x00" in data[:8192]:
        raise UnsafeFileError("binary content detected")
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError:
        return data.decode("latin-1")


# --------------------------------------------------------------------------- models
def sha256_file(path: str | Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


MANIFEST_NAME = "MANIFEST.sha256.json"


def record_model_hash(path: str | Path) -> str:
    """Store the SHA-256 of a serialized artefact in the models manifest."""
    path = Path(path).resolve()
    models_dir = get_settings().models_dir.resolve()
    manifest_path = models_dir / MANIFEST_NAME
    manifest = json.loads(manifest_path.read_text("utf-8")) if manifest_path.exists() else {}
    digest = sha256_file(path)
    manifest[path.relative_to(models_dir).as_posix()] = digest
    manifest_path.write_text(json.dumps(manifest, indent=2, sort_keys=True), "utf-8")
    return digest


def unregister_model(path: str | Path, delete: bool = True) -> None:
    """Remove an artefact from the manifest (and from disk)."""
    path = Path(path).resolve()
    models_dir = get_settings().models_dir.resolve()
    manifest_path = models_dir / MANIFEST_NAME
    if manifest_path.exists():
        manifest = json.loads(manifest_path.read_text("utf-8"))
        manifest.pop(path.relative_to(models_dir).as_posix(), None)
        manifest_path.write_text(json.dumps(manifest, indent=2, sort_keys=True), "utf-8")
    if delete and path.exists():
        path.unlink()


def verify_model_file(path: str | Path) -> None:
    """Refuse to load artefacts outside ``models/`` or whose hash changed."""
    path = Path(path).resolve()
    models_dir = get_settings().models_dir.resolve()
    if models_dir not in path.parents:
        raise ModelIntegrityError(f"refusing to load model outside {models_dir}")
    manifest_path = models_dir / MANIFEST_NAME
    if not manifest_path.exists():
        raise ModelIntegrityError("model manifest missing; retrain or restore models/")
    manifest = json.loads(manifest_path.read_text("utf-8"))
    rel = path.relative_to(models_dir).as_posix()
    expected = manifest.get(rel)
    if expected is None:
        raise ModelIntegrityError(f"{rel} is not registered in the model manifest")
    if sha256_file(path) != expected:
        raise ModelIntegrityError(f"SHA-256 mismatch for {rel}: file was modified")
