import subprocess
import time
import urllib.request
import os
import sys

OLLAMA_EXE = r"C:\Users\Kadir\AppData\Local\Programs\Ollama\ollama.exe"

def is_ollama_running():
    try:
        req = urllib.request.Request("http://127.0.0.1:11434/")
        with urllib.request.urlopen(req, timeout=2) as resp:
            return resp.status == 200
    except Exception:
        return False

def start_ollama():
    if is_ollama_running():
        print("Ollama server is already running.")
        return

    print(f"Starting Ollama from {OLLAMA_EXE}...")
    subprocess.Popen(
        [OLLAMA_EXE, "serve"],
        creationflags=subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL
    )

    for i in range(15):
        time.sleep(1)
        if is_ollama_running():
            print("Ollama server successfully started and responding!")
            return
        print(f"Waiting for Ollama to respond... ({i+1}/15)")

    if not is_ollama_running():
        print("Warning: Ollama did not respond within 15 seconds.")
        sys.exit(1)

if __name__ == "__main__":
    start_ollama()
