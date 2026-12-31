"""Efface les données locales de démonstration (base SQLite et MISP simulé).

    python scripts/reset_demo.py

Arrêter l'API avant de lancer ce script. Les réputations, elles, sont sur la chaîne :
relancer « npm run deploy:local » dans blockchain/ pour les remettre à 50.
"""
from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from backend.config import load_settings  # noqa: E402


def main() -> int:
    settings = load_settings()
    try:
        for path in (settings.database_path, settings.mock_misp_path):
            if path.exists():
                path.unlink()
                print(f"supprimé : {path}")
    except PermissionError:
        sys.exit("Fichier utilisé : arrêter l'API, puis relancer ce script.")
    print("Données locales effacées.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
