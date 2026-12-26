#!/usr/bin/env python3
"""
Master Remote Daemon on Colab G4 (NVIDIA RTX PRO 6000 Blackwell 96GB GDDR7)
Runs detached from WebSocket disconnects (`start_new_session=True`) and executes:
  0. Stage 0: python3 -u /content/00_setup_h100_env.py (if venv_vllm or llama-quantize not built yet)
  1. Stage 2: /content/venv_vllm/bin/python -u /content/02_build_55k_r1_dataset.py
     (Subprocess exits completely -> frees 100% of 96GB VRAM & CPU RAM!)
  2. Stage 3: python3 -u /content/03_train_bf16_h100.py
     (Subprocess exits completely -> frees 100% of 96GB VRAM & CPU RAM!)
  3. Stage 4: python3 -u /content/04_merge_and_quantize_gguf.py
     (Subprocess 4A merges BF16 + sanity checks -> exits -> Subprocess 4B builds Q4_K_M GGUF + 48MB SHA-256 chunks)
"""
import os
import sys
import json
import time
import traceback
import subprocess

WORK_DIR = "/content/nur_v01"
STATUS_FILE = os.path.join(WORK_DIR, "status.json")
PID_FILE = os.path.join(WORK_DIR, "master.pid")


def update_status(stage: str, detail: str, completed: bool = False, error: str = None):
    os.makedirs(WORK_DIR, exist_ok=True)
    data = {}
    if os.path.exists(STATUS_FILE):
        try:
            with open(STATUS_FILE, "r", encoding="utf-8") as f:
                data = json.load(f)
        except Exception:
            data = {}
    data.update({
        "stage": stage,
        "detail": detail,
        "completed": completed,
        "master_pid": os.getpid(),
        "updated_at": time.time(),
    })
    if error:
        data["error"] = error
    with open(STATUS_FILE, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2, ensure_ascii=False)
    print(f"[MASTER {time.strftime('%H:%M:%S')}] {stage}: {detail}", flush=True)


def run_stage(name: str, cmd: list):
    print(f"\n{'='*72}\n[MASTER] Starting {name}: {' '.join(cmd)}\n{'='*72}", flush=True)
    t0 = time.time()
    proc = subprocess.run(cmd)
    dt = (time.time() - t0) / 60.0
    if proc.returncode != 0:
        raise RuntimeError(f"{name} failed with exit code {proc.returncode} after {dt:.1f} min")
    print(f"[MASTER] Completed {name} in {dt:.1f} min.", flush=True)


def main():
    os.makedirs(WORK_DIR, exist_ok=True)
    with open(PID_FILE, "w") as f:
        f.write(str(os.getpid()))

    try:
        # Stage 0: Setup environment if not yet ready
        if not os.path.exists("/content/llama.cpp/build/bin/llama-quantize"):
            run_stage("STAGE_0_SETUP_ENV", [sys.executable, "-u", "/content/00_setup_h100_env.py"])

        vllm_py = "/content/venv_vllm/bin/python" if os.path.exists("/content/venv_vllm/bin/python") else sys.executable
        # Stage 2: 90,000 100% <think> dataset synthesis & assembly (Full-Power 90GB VRAM Blackwell vLLM cu128, TR+EN only)
        run_stage("STAGE_2_DATASET_90K", [vllm_py, "-u", "/content/02_build_55k_r1_dataset.py"])

        # Stage 3: Native 16-bit BF16 LoRA Fine-Tuning (8192 context, Disk-Mapped Arrow)
        run_stage("STAGE_3_TRAIN_BF16", [sys.executable, "-u", "/content/03_train_bf16_h100.py"])

        # Stage 4: Isolated Subprocess Merge BF16 + GGUF Q4_K_M Quantization + 48MB Checksummed Chunks
        run_stage("STAGE_4_MERGE_GGUF", [sys.executable, "-u", "/content/04_merge_and_quantize_gguf.py"])

        update_status("ALL_STAGES_DONE", "Nur v0.1 Q4_K_M GGUF & reports ready for download!", completed=True)
    except Exception as e:
        tb = traceback.format_exc()
        print(f"[MASTER FATAL ERROR]\n{tb}", flush=True)
        update_status("FAILED", str(e), completed=False, error=tb[-2000:])
        sys.exit(1)


if __name__ == "__main__":
    main()
