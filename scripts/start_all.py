"""Lance toute la plateforme : nœud Hardhat, contrat, API et interface. Ctrl+C arrête tout.

    python scripts/start_all.py
"""
from __future__ import annotations

import os
import signal
import socket
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
CHAIN = ROOT / "blockchain"
HARDHAT = CHAIN / "node_modules" / "hardhat" / "internal" / "cli" / "cli.js"
LOGS = ROOT / "var" / "logs"


def port_open(port: int) -> bool:
    try:
        socket.create_connection(("127.0.0.1", port), timeout=0.5).close()
        return True
    except OSError:
        return False


def start(name: str, command: list[str], port: int, cwd: Path = ROOT) -> subprocess.Popen:
    log = (LOGS / f"{name}.log").open("w", encoding="utf-8")
    process = subprocess.Popen(command, cwd=cwd, stdout=log, stderr=subprocess.STDOUT,
                               env=os.environ | {"PYTHONIOENCODING": "utf-8"})
    for _ in range(240):
        if process.poll() is not None:
            raise RuntimeError(f"{name} s'est arrêté : voir var/logs/{name}.log")
        if port_open(port):
            print(f"  prêt : {name} (port {port})")
            return process
        time.sleep(0.5)
    process.terminate()
    raise RuntimeError(f"{name} ne répond pas : voir var/logs/{name}.log")


def main() -> int:
    sys.stdout.reconfigure(encoding="utf-8")
    if not (ROOT / ".env").exists():
        sys.exit("Fichier .env absent : lancer « python scripts/init_env.py ».")
    if not HARDHAT.exists():
        sys.exit("Hardhat absent : lancer « npm ci » dans blockchain/.")
    busy = [p for p in (8545, 8000, 8501) if port_open(p)]
    if busy:
        sys.exit(f"Port(s) déjà utilisé(s) : {busy}. Arrêter les services en cours.")
    signal.signal(signal.SIGTERM, signal.default_int_handler)  # un arrêt du système ferme aussi les services
    LOGS.mkdir(parents=True, exist_ok=True)
    running: list[subprocess.Popen] = []
    try:
        running.append(start("hardhat", ["node", str(HARDHAT), "node", "--hostname", "127.0.0.1"], 8545, CHAIN))
        subprocess.run(["node", str(HARDHAT), "run", "scripts/deploy.js", "--network", "localhost"], cwd=CHAIN, check=True)
        running.append(start("api", [sys.executable, "-m", "uvicorn", "backend.main:app", "--host", "127.0.0.1",
                                     "--port", "8000"], 8000))
        running.append(start("streamlit", [sys.executable, "-m", "streamlit", "run", "frontend/app.py",
                                           "--server.headless", "true", "--server.address", "127.0.0.1",
                                           "--server.port", "8501"], 8501))
        print("\nInterface : http://127.0.0.1:8501\nAPI       : http://127.0.0.1:8000/docs\nCtrl+C pour tout arrêter.")
        while all(p.poll() is None for p in running):
            time.sleep(1)
        print("Un service s'est arrêté : voir var/logs/.")
        return 1
    except KeyboardInterrupt:
        return 0
    except (RuntimeError, subprocess.CalledProcessError) as exc:
        print(exc)
        return 1
    finally:
        for process in reversed(running):
            process.terminate()
        for process in running:
            process.wait(timeout=15)


if __name__ == "__main__":
    sys.exit(main())
