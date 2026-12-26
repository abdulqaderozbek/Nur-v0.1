#!/usr/bin/env python3
"""
Nur v0.1 — Official Hugging Face Hub Publisher (`tenseai/Nur-v0.1`)
- Publishes 100% PUBLIC (`private=False`) repository `tenseai/Nur-v0.1`:
  1. Model Card (`README.md`), config/tokenizer JSONs, `metrics/` real compiler/PoC benchmark artifacts, and `lora_adapter/` (`FP32` `LoRA r=64, alpha=128`).
  2. Full UNCOMPRESSED `16-Bit BF16` merged Safetensors shards (`model-00001..00004-of-000004.safetensors`, ~29.6 GB) via child-process zero-RAM streaming merge (<350 MB RAM, 0 MB GPU VRAM, torch unloaded before upload).
  3. Compressed `4-Bit Q4_K_M` GGUF (`gguf/nur_v0.1_q4_k_m.gguf`, 8.371 GB) + `gguf/Modelfile_nur_v0.1`.
- Zero hardcoded tokens: uses locally authenticated Hugging Face cache (`~/.cache/huggingface/token`).
"""
import os

# Strictly cap hf_xet Rust worker & buffer virtual memory (<300 MB) BEFORE importing huggingface_hub
os.environ["HF_HUB_ENABLE_HF_TRANSFER"] = "0"
os.environ["HF_XET_CLIENT_AC_MAX_UPLOAD_CONCURRENCY"] = "3"
os.environ["HF_XET_CLIENT_AC_INITIAL_UPLOAD_CONCURRENCY"] = "2"
os.environ["HF_XET_CLIENT_AC_MAX_DOWNLOAD_CONCURRENCY"] = "4"
os.environ["HF_XET_DATA_MAX_CONCURRENT_FILE_INGESTION"] = "1"
os.environ["HF_XET_DATA_MAX_CONCURRENT_FILE_DOWNLOADS"] = "2"
os.environ["HF_XET_SHARD_CHUNK_INDEX_TABLE_MAX_SIZE"] = "2097152"
os.environ["HF_XET_RECONSTRUCTION_DOWNLOAD_BUFFER_LIMIT"] = "268435456"
os.environ["HF_XET_RECONSTRUCTION_DOWNLOAD_BUFFER_SIZE"] = "134217728"
os.environ["HF_XET_RECONSTRUCTION_MIN_PREFETCH_BUFFER"] = "67108864"

import gc
import sys
import time
import shutil
import subprocess
from pathlib import Path

from huggingface_hub import HfApi, hf_hub_download

ROOT = Path(__file__).resolve().parent.parent
BUILD_DIR = ROOT / "outputs" / "hf_build_v01"
LORA_DIR = BUILD_DIR / "lora_extracted" / "nur_v01_lora_final"
TMP_BASE_DIR = BUILD_DIR / "tmp_base"
TMP_MERGED_DIR = BUILD_DIR / "tmp_merged"
MODEL_CARD_PATH = BUILD_DIR / "HF_MODEL_CARD_README.md"

BASE_REPO = "deepseek-ai/DeepSeek-R1-Distill-Qwen-14B"
TARGET_REPO = "tenseai/Nur-v0.1"
LORA_SCALE = 128.0 / 64.0  # lora_alpha=128 / r=64 = 2.0


def merge_single_shard_worker(base_shard_path: str, adapter_path: str, out_shard_path: str) -> None:
    """Runs inside an isolated child process so torch's ~1.5 GB virtual commit is 100% released before upload."""
    import json as _json
    import math as _math
    import struct as _struct
    import torch
    from safetensors import safe_open

    lora_key_map = {}
    with safe_open(adapter_path, framework="pt", device="cpu") as lf:
        for k in lf.keys():
            if not k.startswith("base_model.model."):
                continue
            rem = k[len("base_model.model."):]
            if rem.endswith(".lora_A.weight"):
                bw = rem[:-len(".lora_A.weight")] + ".weight"
                lora_key_map.setdefault(bw, {})["A"] = k
            elif rem.endswith(".lora_B.weight"):
                bw = rem[:-len(".lora_B.weight")] + ".weight"
                lora_key_map.setdefault(bw, {})["B"] = k
    assert len(lora_key_map) == 336, f"Expected 336 LoRA linear modules, got {len(lora_key_map)}"

    tmp_out = out_shard_path + ".part"
    merged_cnt = 0
    with safe_open(base_shard_path, framework="pt", device="cpu") as f, safe_open(adapter_path, framework="pt", device="cpu") as lf:
        keys = list(f.keys())
        header = {"__metadata__": {"format": "pt"}}
        offset = 0
        key_specs = []
        for k in keys:
            sl = f.get_slice(k)
            shape = list(sl.get_shape())
            dt_str = sl.get_dtype()
            out_st_dtype = "BF16" if dt_str in ("BF16", "F16", "F32") else dt_str
            ebytes = 2 if out_st_dtype in ("BF16", "F16") else (4 if out_st_dtype in ("F32", "I32") else (8 if out_st_dtype == "I64" else 1))
            nbytes = int(_math.prod(shape)) * ebytes
            header[k] = {"dtype": out_st_dtype, "shape": shape, "data_offsets": [offset, offset + nbytes]}
            key_specs.append((k, out_st_dtype, nbytes))
            offset += nbytes

        hdr_bytes = _json.dumps(header, separators=(",", ":")).encode("utf-8")
        pad_len = (8 - (len(hdr_bytes) % 8)) % 8
        if pad_len:
            hdr_bytes += b" " * pad_len

        with open(tmp_out, "wb") as out_f:
            out_f.write(_struct.pack("<Q", len(hdr_bytes)))
            out_f.write(hdr_bytes)
            for k, out_st_dtype, expected_nbytes in key_specs:
                w = f.get_tensor(k)
                if k in lora_key_map:
                    A = lf.get_tensor(lora_key_map[k]["A"]).to(dtype=torch.float32)
                    B = lf.get_tensor(lora_key_map[k]["B"]).to(dtype=torch.float32)
                    w_fp32 = w.to(dtype=torch.float32)
                    w_fp32.addmm_(B, A, beta=1.0, alpha=LORA_SCALE)
                    t_out = w_fp32.to(dtype=torch.bfloat16).contiguous()
                    del w_fp32, A, B
                    merged_cnt += 1
                else:
                    t_out = (w.to(dtype=torch.bfloat16) if w.is_floating_point() else w).contiguous()
                raw_bytes = t_out.view(torch.uint8).numpy().tobytes()
                assert len(raw_bytes) == expected_nbytes, f"Byte size mismatch on {k}"
                out_f.write(raw_bytes)
                del w, t_out, raw_bytes

    with safe_open(tmp_out, framework="pt", device="cpu") as vf:
        assert len(list(vf.keys())) == len(keys), "Safetensors key count mismatch!"
    os.replace(tmp_out, out_shard_path)
    print(f"    [MERGE-WORKER] Verified {len(keys)} tensors ({merged_cnt} LoRA-merged) -> {out_shard_path}", flush=True)


def verify_existing_safetensors(shard_path: Path) -> bool:
    if not shard_path.exists() or shard_path.stat().st_size < 1024 * 1024:
        return False
    import json as _json
    import struct as _struct
    try:
        sz = shard_path.stat().st_size
        with open(shard_path, "rb") as f:
            hdr_len = _struct.unpack("<Q", f.read(8))[0]
            hdr = _json.loads(f.read(hdr_len).decode("utf-8"))
        max_end = max(v["data_offsets"][1] for k, v in hdr.items() if k != "__metadata__")
        return (8 + hdr_len + max_end) == sz
    except Exception:
        return False


def main():
    api = HfApi()
    me = api.whoami()
    print(f"[HF-PUBLISH] Authenticated as: {me.get('name')} -> Target Public Repo: https://huggingface.co/{TARGET_REPO}", flush=True)

    api.create_repo(repo_id=TARGET_REPO, repo_type="model", private=False, exist_ok=True)
    existing_remote = set(api.list_repo_files(repo_id=TARGET_REPO, repo_type="model"))
    print(f"[HF-PUBLISH] Public repo '{TARGET_REPO}' ready (currently {len(existing_remote)} files).", flush=True)

    # -------------------------------------------------------------------------
    # STEP 1: Upload Model Card, Base Config/Tokenizer JSONs, Metrics & LoRA
    # -------------------------------------------------------------------------
    print("\n[STEP 1/4] Uploading Model Card (README.md), Config/Tokenizer, Metrics & FP32 LoRA Adapter...", flush=True)
    api.upload_file(
        path_or_fileobj=str(MODEL_CARD_PATH),
        path_in_repo="README.md",
        repo_id=TARGET_REPO,
        repo_type="model",
        commit_message="Publish Nur v0.1 Model Card, architecture & real compiler/PoC benchmark metrics",
    )

    meta_staging = BUILD_DIR / "meta_staging"
    meta_staging.mkdir(parents=True, exist_ok=True)

    base_small_files = [
        "LICENSE",
        "config.json",
        "generation_config.json",
        "model.safetensors.index.json",
        "tokenizer.json",
        "tokenizer_config.json",
    ]
    for bfn in base_small_files:
        if bfn not in existing_remote:
            dl_p = hf_hub_download(repo_id=BASE_REPO, filename=bfn, local_dir=str(meta_staging))
            api.upload_file(
                path_or_fileobj=dl_p,
                path_in_repo=bfn,
                repo_id=TARGET_REPO,
                repo_type="model",
                commit_message=f"Add {bfn}",
            )
            print(f"  [+] Uploaded {bfn}", flush=True)

    if (LORA_DIR / "chat_template.jinja").exists() and "chat_template.jinja" not in existing_remote:
        api.upload_file(
            path_or_fileobj=str(LORA_DIR / "chat_template.jinja"),
            path_in_repo="chat_template.jinja",
            repo_id=TARGET_REPO,
            repo_type="model",
            commit_message="Add DeepSeek-R1 <think> chat_template.jinja",
        )

    # Upload Modelfile
    modelfile_p = ROOT / "outputs" / "gguf" / "Modelfile_nur_v0.1"
    if modelfile_p.exists() and "gguf/Modelfile_nur_v0.1" not in existing_remote:
        api.upload_file(
            path_or_fileobj=str(modelfile_p),
            path_in_repo="gguf/Modelfile_nur_v0.1",
            repo_id=TARGET_REPO,
            repo_type="model",
            commit_message="Add Ollama Modelfile_nur_v0.1",
        )

    # Upload raw verification & real benchmark metric files
    metric_files = [
        ROOT / "outputs" / "reports_v01" / "training_report_v01.json",
        ROOT / "outputs" / "reports_v01" / "dataset_stats_v01.json",
        ROOT / "outputs" / "reports_v01" / "train_metrics_v01.json",
        ROOT / "outputs" / "reports_v01" / "local_verification_v01.json",
        ROOT / "reports" / "BF16_VS_Q4KM_COMPARISON_v01.md",
        ROOT / "reports" / "REALWORLD_CVE_EXECUTION_BENCHMARK_v01_bf16_uncompressed.md",
        ROOT / "reports" / "REALWORLD_CVE_EXECUTION_BENCHMARK_v01_q4km_compressed.md",
        ROOT / "reports" / "CYBERSEC_BENCHMARK_REAL.md",
        ROOT / "reports" / "realworld_cve_execution_v01_bf16_uncompressed.json",
        ROOT / "reports" / "realworld_cve_execution_v01_q4km_compressed.json",
        ROOT / "reports" / "benchmark_results.json",
    ]
    for mf in metric_files:
        if mf.exists():
            r_dest = f"metrics/{mf.name}"
            if r_dest not in existing_remote:
                api.upload_file(
                    path_or_fileobj=str(mf),
                    path_in_repo=r_dest,
                    repo_id=TARGET_REPO,
                    repo_type="model",
                    commit_message=f"Add verified real metric artifact {mf.name}",
                )
                print(f"  [+] Uploaded {r_dest}", flush=True)

    # Upload FP32 LoRA r=64 adapter
    for lfn in ["adapter_config.json", "adapter_model.safetensors"]:
        lp = LORA_DIR / lfn
        r_dest = f"lora_adapter/{lfn}"
        if lp.exists() and r_dest not in existing_remote:
            print(f"  [*] Uploading {r_dest} ({lp.stat().st_size / (1024**2):.1f} MB)...", flush=True)
            api.upload_file(
                path_or_fileobj=str(lp),
                path_in_repo=r_dest,
                repo_id=TARGET_REPO,
                repo_type="model",
                commit_message=f"Upload unmerged FP32 LoRA r=64 adapter ({lfn})",
            )
            print(f"  [+] Uploaded {r_dest}", flush=True)

    # -------------------------------------------------------------------------
    # STEP 2: Stream-Merge & Upload 4 Uncompressed 16-Bit BF16 Safetensors Shards
    # -------------------------------------------------------------------------
    print("\n[STEP 2/4] Building & Uploading UNCOMPRESSED 16-Bit BF16 Safetensors Shards (4 shards, ~29.6 GB)...", flush=True)
    print("  [*] Low-RAM isolated child-worker mode (<330 MB virtual commit; torch unloaded before hf_xet upload)", flush=True)

    existing_remote = set(api.list_repo_files(repo_id=TARGET_REPO, repo_type="model"))
    adapter_file = str(LORA_DIR / "adapter_model.safetensors")

    for idx in range(1, 5):
        shard_name = f"model-0000{idx}-of-000004.safetensors"
        if shard_name in existing_remote:
            print(f"  [SKIP] {shard_name} already present on {TARGET_REPO}!", flush=True)
            continue

        TMP_MERGED_DIR.mkdir(parents=True, exist_ok=True)
        out_shard_p = TMP_MERGED_DIR / shard_name

        if verify_existing_safetensors(out_shard_p):
            out_gb = out_shard_p.stat().st_size / (1024**3)
            print(f"\n  [{idx}/4] Reusing already-merged & verified {shard_name} on disk ({out_gb:.2f} GiB BF16)!", flush=True)
        else:
            TMP_BASE_DIR.mkdir(parents=True, exist_ok=True)
            t0 = time.time()
            print(f"\n  [{idx}/4] Downloading base {shard_name} from {BASE_REPO}...", flush=True)
            base_shard_p = Path(hf_hub_download(repo_id=BASE_REPO, filename=shard_name, local_dir=str(TMP_BASE_DIR)))
            print(f"  [{idx}/4] Downloaded {shard_name} ({base_shard_p.stat().st_size / (1024**3):.2f} GiB) in {time.time()-t0:.1f}s. Spawning isolated merge worker...", flush=True)

            t_m0 = time.time()
            subprocess.run(
                [sys.executable, "-u", str(Path(__file__).resolve()), "--merge-worker", str(base_shard_p), adapter_file, str(out_shard_p)],
                check=True,
            )
            shutil.rmtree(TMP_BASE_DIR, ignore_errors=True)
            out_gb = out_shard_p.stat().st_size / (1024**3)
            print(f"  [{idx}/4] Isolated merge worker completed {shard_name} ({out_gb:.2f} GiB BF16) in {time.time()-t_m0:.1f}s! Uploading to Hugging Face...", flush=True)

        gc.collect()
        t_u0 = time.time()
        for attempt in range(1, 4):
            try:
                api.upload_file(
                    path_or_fileobj=str(out_shard_p),
                    path_in_repo=shard_name,
                    repo_id=TARGET_REPO,
                    repo_type="model",
                    commit_message=f"Upload uncompressed 16-bit BF16 merged weights ({shard_name})",
                )
                break
            except Exception as up_err:
                print(f"  [WARN] Upload attempt {attempt}/3 for {shard_name} raised {type(up_err).__name__}: {up_err}", flush=True)
                if attempt == 3:
                    raise
                time.sleep(5 * attempt)

        print(f"  [{idx}/4] SUCCESS! Uploaded {shard_name} ({out_gb:.2f} GiB) in {time.time()-t_u0:.1f}s!", flush=True)
        shutil.rmtree(TMP_MERGED_DIR, ignore_errors=True)

    print("\n[STEP 2/4] Completed all 4 Uncompressed 16-Bit BF16 Safetensors shards!", flush=True)

    # -------------------------------------------------------------------------
    # STEP 3: Upload Compressed 4-Bit Q4_K_M GGUF (8.371 GB)
    # -------------------------------------------------------------------------
    gguf_local = ROOT / "outputs" / "gguf" / "nur_v0.1_q4_k_m.gguf"
    existing_remote = set(api.list_repo_files(repo_id=TARGET_REPO, repo_type="model"))
    if gguf_local.exists() and "gguf/nur_v0.1_q4_k_m.gguf" not in existing_remote:
        gguf_gb = gguf_local.stat().st_size / (1024**3)
        print(f"\n[STEP 3/4] Uploading Quantized Q4_K_M GGUF ({gguf_gb:.3f} GiB) -> gguf/nur_v0.1_q4_k_m.gguf...", flush=True)
        t_g0 = time.time()
        for attempt in range(1, 4):
            try:
                api.upload_file(
                    path_or_fileobj=str(gguf_local),
                    path_in_repo="gguf/nur_v0.1_q4_k_m.gguf",
                    repo_id=TARGET_REPO,
                    repo_type="model",
                    commit_message="Upload quantized Q4_K_M GGUF (8.371 GiB) for local deployment",
                )
                break
            except Exception as up_err:
                print(f"  [WARN] GGUF upload attempt {attempt}/3 raised {type(up_err).__name__}: {up_err}", flush=True)
                if attempt == 3:
                    raise
                time.sleep(5 * attempt)
        print(f"  [+] Uploaded gguf/nur_v0.1_q4_k_m.gguf in {time.time()-t_g0:.1f}s!", flush=True)

    # -------------------------------------------------------------------------
    # STEP 4: Final Remote Repository Audit
    # -------------------------------------------------------------------------
    info = api.repo_info(repo_id=TARGET_REPO, repo_type="model", files_metadata=True)
    total_remote_gb = sum((s.size or 0) for s in (info.siblings or [])) / (1024**3)
    print("\n" + "=" * 78, flush=True)
    print(f"  HUGGING FACE PUBLIC RELEASE COMPLETE: https://huggingface.co/{TARGET_REPO}", flush=True)
    print(f"  Visibility: PUBLIC (private={info.private}) | Files: {len(info.siblings or [])} | Total Size: {total_remote_gb:.2f} GiB", flush=True)
    print("=" * 78, flush=True)
    for sib in (info.siblings or []):
        sz_mb = (sib.size or 0) / (1024**2)
        print(f"  - {sib.rfilename:<58} {sz_mb:>9.2f} MB", flush=True)


if __name__ == "__main__":
    if len(sys.argv) == 5 and sys.argv[1] == "--merge-worker":
        merge_single_shard_worker(sys.argv[2], sys.argv[3], sys.argv[4])
    else:
        main()
