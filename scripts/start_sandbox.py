"""
Nur-CyberSec Sandbox Launcher
Starts the vulnerable target service on http://127.0.0.1:9090.
"""

import subprocess
import sys
import time
import urllib.request
import json
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parent.parent
SANDBOX_TARGET = ROOT_DIR / "sandbox" / "target_app.py"
PYTHON_EXE = ROOT_DIR / "venv" / "Scripts" / "python.exe"
if not PYTHON_EXE.exists():
    PYTHON_EXE = sys.executable

def is_sandbox_running():
    try:
        req = urllib.request.Request("http://127.0.0.1:9090/health")
        with urllib.request.urlopen(req, timeout=2) as resp:
            data = json.loads(resp.read().decode())
            return data.get("status") == "online"
    except Exception:
        return False

def start_sandbox():
    if is_sandbox_running():
        print("[OK] Sandbox hedef servisi zaten çalışıyor (http://127.0.0.1:9090).")
        return True

    print("[*] Sandbox hedef servisi başlatılıyor (Port 9090)...")
    proc = subprocess.Popen(
        [str(PYTHON_EXE), str(SANDBOX_TARGET)],
        cwd=str(ROOT_DIR),
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL
    )

    for _ in range(10):
        time.sleep(1)
        if is_sandbox_running():
            print("[OK] Sandbox hedef servisi başarıyla ayağa kalktı!")
            print("    [*] Adres: http://127.0.0.1:9090")
            print("    [*] Zafiyetler: Race Condition, SQLi, IDOR, SSRF, CmdInj")
            return True

    print("[!] Hata: Sandbox servisi belirtilen sürede başlatılamadı.")
    return False

if __name__ == "__main__":
    start_sandbox()
