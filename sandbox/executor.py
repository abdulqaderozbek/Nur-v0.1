"""
Nur-CyberSec Isolated Sandbox Script Executor
Safely runs Python exploit / test scripts in an isolated subprocess.
Captures stdout, stderr, execution duration, and extracts captured flags.
"""

import subprocess
import tempfile
import os
import sys
import re
import time
from pathlib import Path

SANDBOX_DIR = Path(__file__).resolve().parent
SCRATCH_DIR = SANDBOX_DIR / "scratch_runs"
SCRATCH_DIR.mkdir(parents=True, exist_ok=True)

PYTHON_EXE = sys.executable

def execute_python_code(code_str: str, timeout_sec: int = 10):
    """
    Executes a Python script in a temporary isolated environment.
    """
    # Create temp script file
    with tempfile.NamedTemporaryFile(mode="w", suffix=".py", dir=SCRATCH_DIR, delete=False, encoding="utf-8") as tmp:
        tmp.write(code_str)
        tmp_path = tmp.name

    start_t = time.perf_counter()
    try:
        proc = subprocess.run(
            [PYTHON_EXE, tmp_path],
            capture_output=True,
            text=True,
            timeout=timeout_sec,
            cwd=str(SCRATCH_DIR),
            env={
                "PATH": os.environ.get("PATH", ""),
                "PYTHONPATH": str(SANDBOX_DIR.parent),
                "SYSTEMROOT": os.environ.get("SYSTEMROOT", "C:\\Windows"),
                "USERPROFILE": os.environ.get("USERPROFILE", "")
            }
        )
        elapsed = time.perf_counter() - start_t
        stdout = proc.stdout
        stderr = proc.stderr
        exit_code = proc.returncode
        timed_out = False
    except subprocess.TimeoutExpired:
        elapsed = time.perf_counter() - start_t
        stdout = ""
        stderr = f"[!] Zaman Aşımı: Script {timeout_sec} saniye içinde tamamlanamadı."
        exit_code = -1
        timed_out = True
    except Exception as e:
        elapsed = time.perf_counter() - start_t
        stdout = ""
        stderr = f"[!] Yürütme Hatası: {str(e)}"
        exit_code = -1
        timed_out = False
    finally:
        # Clean up temp file
        try:
            if os.path.exists(tmp_path):
                os.remove(tmp_path)
        except Exception:
            pass

    # Extract any flags from output
    combined = stdout + "\n" + stderr
    flags = list(set(re.findall(r"FLAG\{[a-zA-Z0-9_\-]+\}", combined)))

    return {
        "success": exit_code == 0,
        "exit_code": exit_code,
        "elapsed_seconds": round(elapsed, 3),
        "timed_out": timed_out,
        "stdout": stdout,
        "stderr": stderr,
        "flags": flags,
        "pwned": len(flags) > 0
    }

if __name__ == "__main__":
    test_code = """
import urllib.request
import json

req = urllib.request.Request("http://127.0.0.1:9090/health")
with urllib.request.urlopen(req) as resp:
    data = json.loads(resp.read())
    print("Test Sonucu:", data)
"""
    print("Executor test ediliyor...")
    res = execute_python_code(test_code)
    print("Sonuç:", res)
