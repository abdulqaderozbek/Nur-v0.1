#!/usr/bin/env python3
"""
Stage 0: G4 (NVIDIA RTX PRO 6000 Blackwell 96GB GDDR7) Hardware Audit & Clean Setup
- Preserves Colab's native Blackwell-ready PyTorch 2.14+cu130, transformers, peft, accelerate, datasets untouched!
- Extracts local_raw_security.tar.gz AND (if migrated) buckets_cache.tar.gz so zero dataset work is repeated!
- Creates isolated /content/venv_vllm for ultra-fast Blackwell vLLM BF16 synthesis.
- Clones and builds CPU `llama-quantize` (~35s on AMD Turin).
"""
import os
import sys
import json
import shutil
import tarfile
import subprocess

WORK_DIR = "/content/nur_v01"
RAW_LOCAL_DIR = os.path.join(WORK_DIR, "raw_local")
BUCKET_DIR = os.path.join(WORK_DIR, "data_buckets")
STATUS_FILE = os.path.join(WORK_DIR, "status.json")


def run(cmd, check=True):
    print(f"[SETUP] $ {cmd}", flush=True)
    res = subprocess.run(cmd, shell=True)
    if check and res.returncode != 0:
        raise RuntimeError(f"Command failed ({res.returncode}): {cmd}")
    return res.returncode


def write_status(stage, detail, extra=None):
    os.makedirs(WORK_DIR, exist_ok=True)
    payload = {"stage": stage, "detail": detail, "completed": False}
    if extra:
        payload.update(extra)
    with open(STATUS_FILE, "w", encoding="utf-8") as f:
        json.dump(payload, f, indent=2, ensure_ascii=False)


def main():
    os.makedirs(WORK_DIR, exist_ok=True)
    os.makedirs(RAW_LOCAL_DIR, exist_ok=True)
    os.makedirs(BUCKET_DIR, exist_ok=True)
    write_status("STAGE_0_SETUP", "Auditing G4 (RTX PRO 6000 Blackwell 96GB) GPU, RAM, and Disk...")

    run("nvidia-smi")
    total, used, free = shutil.disk_usage("/content")
    print(f"[DISK] Total: {total/1e9:.1f} GB | Used: {used/1e9:.1f} GB | Free: {free/1e9:.1f} GB", flush=True)

    import torch
    gpu_name = torch.cuda.get_device_name(0) if torch.cuda.is_available() else "NO_GPU"
    vram_gb = torch.cuda.get_device_properties(0).total_memory / (1024**3) if torch.cuda.is_available() else 0.0
    bf16_ok = torch.cuda.is_bf16_supported() if torch.cuda.is_available() else False
    print(
        f"[TORCH] version={torch.__version__} | cuda={torch.version.cuda} | GPU={gpu_name} ({vram_gb:.1f} GB) | bf16={bf16_ok}",
        flush=True,
    )
    if not torch.cuda.is_available():
        raise RuntimeError("CUDA GPU is NOT available on this Colab runtime!")

    # Extract local raw security data
    tar_path = "/content/local_raw_security.tar.gz"
    if os.path.exists(tar_path):
        print(f"[DATA] Extracting {tar_path} -> {RAW_LOCAL_DIR}", flush=True)
        with tarfile.open(tar_path, "r:gz") as tf:
            tf.extractall(RAW_LOCAL_DIR)

    # Extract migrated bucket cache if present
    bcache = "/content/buckets_cache.tar.gz"
    if os.path.exists(bcache):
        print(f"[DATA] Extracting migrated {bcache} -> {BUCKET_DIR}", flush=True)
        with tarfile.open(bcache, "r:gz") as tf:
            tf.extractall(BUCKET_DIR)
        os.remove(bcache)
        print("[DATA] Restored cached buckets:", os.listdir(BUCKET_DIR), flush=True)

    # Install lightweight GGUF converter helpers WITHOUT touching system torch/transformers/peft!
    write_status("STAGE_0_SETUP", "Installing uv + GGUF converter helpers (preserving native CUDA 13.0 PyTorch)...")
    run("pip install -q -U uv")
    run("uv pip install --system gguf sentencepiece protobuf psutil")
    if vram_gb < 35.0:
        run("uv pip install --system --no-deps bitsandbytes || uv pip install --system bitsandbytes")

    # Verify system torch is still CUDA-enabled!
    run("python3 -c 'import torch; assert torch.cuda.is_available(), \"System torch lost CUDA!\"; print(\"System CUDA Torch Verified:\", torch.__version__, torch.cuda.get_device_name(0))'")

    # Isolated vLLM virtualenv (skip completely if final dataset already exists on Google Drive!)
    gdrive_train = "/content/drive/MyDrive/Nur_v0.1_Cloud_Backup/dataset_v01/train_55k.jsonl"
    run("apt-get update -qq && apt-get install -y -qq cmake build-essential ninja-build")
    if os.path.exists(gdrive_train):
        print(f"[SETUP] Found completed dataset on Google Drive ({gdrive_train}) — skipping vLLM install!", flush=True)
    elif not os.path.exists("/content/venv_vllm/bin/python"):
        write_status("STAGE_0_SETUP", "Creating isolated /content/venv_vllm (vllm==0.24.0+cu128 + ninja)...")
        run("uv venv /content/venv_vllm --python python3.12 || uv venv /content/venv_vllm --python python3")
        run('uv pip install --python /content/venv_vllm/bin/python --torch-backend=cu128 "vllm==0.24.0" datasets')

    # Clone & build CPU llama-quantize (~35s)
    write_status("STAGE_0_SETUP", "Building llama.cpp (convert_hf_to_gguf + llama-quantize)...")
    llama_dir = "/content/llama.cpp"
    if not os.path.exists(os.path.join(llama_dir, "build/bin/llama-quantize")):
        if not os.path.exists(llama_dir):
            run(f"git clone --depth 1 https://github.com/ggml-org/llama.cpp.git {llama_dir}")
        run(
            f"cmake -S {llama_dir} -B {llama_dir}/build -DGGML_CUDA=OFF -DLLAMA_CURL=OFF && "
            f"cmake --build {llama_dir}/build --config Release --target llama-quantize -j $(nproc)"
        )

    write_status(
        "STAGE_0_READY",
        f"Environment ready on {gpu_name} ({vram_gb:.1f} GB VRAM, {free/1e9:.1f} GB disk free)",
        {"gpu_name": gpu_name, "vram_gb": round(vram_gb, 2), "free_disk_gb": round(free / 1e9, 2)},
    )
    print("[SETUP] G4 BLACKWELL 96GB ENVIRONMENT 100% READY!", flush=True)


if __name__ == "__main__":
    main()
