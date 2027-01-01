"""Crée le fichier .env local avec des clés d'API aléatoires.

    python scripts/init_env.py            # ne touche pas à un .env existant
"""
from __future__ import annotations

import re
import secrets
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def main() -> int:
    target = ROOT / ".env"
    if target.exists():
        print(".env existe déjà : aucune modification.")
        return 0
    template = (ROOT / ".env.example").read_text("utf-8")
    content = re.sub(r"^(ORG_[ABC]_API_KEY)=.*$", lambda m: f"{m[1]}={secrets.token_urlsafe(24)}", template, flags=re.M)
    target.write_text(content, "utf-8")
    print("Fichier .env créé avec trois clés d'API locales. Ne pas le versionner.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
