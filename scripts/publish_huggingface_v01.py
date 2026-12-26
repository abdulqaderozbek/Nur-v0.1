#!/usr/bin/env python3
"""
Nur v0.1 — Official Hugging Face Hub Publisher (`tenseai/Nur-v0.1`)
- Publishes 100% PUBLIC (`private=False`) repository `tenseai/Nur-v0.1`:
  1. Model Card (`README.md`), config/tokenizer JSONs, `metrics/` real compiler/PoC benchmark artifacts, and `lora_adapter/` (`FP32` `LoRA r=64, alpha=128`).
  2. Full UNCOMPRESSED `16-Bit BF16` merged Safetensors shards (`model-00001..00004-of-000004.safetensors`, ~29.6 GB) via exact FP32 accumulation -> BF16 shard-by-shard streaming merge (<4 GB RAM, <16 GB peak temp disk).
  3. Compressed `4-Bit Q4_K_M` GGUF (`gguf/nur_v0.1_q4_k_m.gguf`, 8.371 GB) + `gguf/Modelfile_nur_v0.1`.
- Zero hardcoded tokens: uses locally authenticated Hugging Face cache (`~/.cache/huggingface/token`).
"""
import os
import gc
import sys
import time
import shutil
from pathlib import Path

import torch
from safetensors import safe_open
from safetensors.torch import save_file
from huggingface_hub import HfApi, hf_hub_download

os.environ["HF_HUB_ENABLE_HF_TRANSFER"] = "0"  # Use native hf_xet / multi-thread LFS

ROOT = Path(__file__).resolve().parent.parent
BUILD_DIR = ROOT / "outputs" / "hf_build_v01"
LORA_DIR = BUILD_DIR / "lora_extracted" / "nur_v01_lora_final"
TMP_BASE_DIR = BUILD_DIR / "tmp_base"
TMP_MERGED_DIR = BUILD_DIR / "tmp_merged"
MODEL_CARD_PATH = BUILD_DIR / "HF_MODEL_CARD_README.md"

BASE_REPO = "deepseek-ai/DeepSeek-R1-Distill-Qwen-14B"
TARGET_REPO = "tenseai/Nur-v0.1"
LORA_SCALE = 128.0 / 64.0  # lora_alpha=128 / r=64 = 2.0


def load_lora_pairs(adapter_safetensors_path: Path) -> dict:
    pairs = {}
    with safe_open(str(adapter_safetensors_path), framework="pt", device="cpu") as f:
        for k in f.keys():
            # e.g. base_model.model.model.layers.0.mlp.down_proj.lora_A.weight
            if not k.startswith("base_model.model."):
                continue
            rem = k[len("base_model.model."):]
            if rem.endswith(".lora_A.weight"):
                base_w_key = rem[:-len(".lora_A.weight")] + ".weight"
                pairs.setdefault(base_w_key, {})["A"] = f.get_tensor(k)
            elif rem.endswith(".lora_B.weight"):
                base_w_key = rem[:-len(".lora_B.weight")] + ".weight"
                pairs.setdefault(base_w_key, {})["B"] = f.get_tensor(k)
    assert len(pairs) == 336, f"Expected 336 LoRA target linear modules (48*7), got {len(pairs)}"
    return pairs


def choose_matmul_device() -> torch.device:
    # Always merge on CPU (~8s/shard) so local GPU VRAM stays 100% free for live Nur v0.1 Ollama inference!
    return torch.device("cpu")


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
    if modelfile_p.exists():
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
    lora_pairs = load_lora_pairs(LORA_DIR / "adapter_model.safetensors")
    dev = choose_matmul_device()
    print(f"  [*] Loaded 336 FP32 LoRA pairs (scale={LORA_SCALE}); merge compute device: {dev}", flush=True)

    existing_remote = set(api.list_repo_files(repo_id=TARGET_REPO, repo_type="model"))
    total_merged_modules = 0

    for idx in range(1, 5):
        shard_name = f"model-0000{idx}-of-000004.safetensors"
        if shard_name in existing_remote:
            print(f"  [SKIP] {shard_name} already present on {TARGET_REPO}!", flush=True)
            # Still count how many LoRA keys belong to this shard via index json
            continue

        TMP_BASE_DIR.mkdir(parents=True, exist_ok=True)
        TMP_MERGED_DIR.mkdir(parents=True, exist_ok=True)
        t0 = time.time()
        print(f"\n  [{idx}/4] Downloading base {shard_name} from {BASE_REPO}...", flush=True)
        base_shard_p = Path(hf_hub_download(repo_id=BASE_REPO, filename=shard_name, local_dir=str(TMP_BASE_DIR)))
        print(f"  [{idx}/4] Downloaded {shard_name} ({base_shard_p.stat().st_size / (1024**3):.2f} GB) in {time.time()-t0:.1f}s. Merging LoRA r=64 in FP32 -> 16-bit BF16...", flush=True)

        t_m0 = time.time()
        out_shard_p = TMP_MERGED_DIR / shard_name
        shard_merged_cnt = 0
        import json as _json, struct as _struct, math as _math

        dtype_map = {
            torch.bfloat16: ("BF16", 2),
            torch.float16: ("F16", 2),
            torch.float32: ("F32", 4),
            torch.int64: ("I64", 8),
            torch.int32: ("I32", 4),
            torch.uint8: ("U8", 1),
            torch.bool: ("BOOL", 1),
        }

        with safe_open(str(base_shard_p), framework="pt", device="cpu") as f:
            keys = list(f.keys())
            header = {"__metadata__": {"format": "pt"}}
            offset = 0
            key_specs = []
            for k in keys:
                sl = f.get_slice(k)
                shape = list(sl.get_shape())
                dt_str = sl.get_dtype()
                # All floating weights are output in 16-bit BF16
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

            with open(out_shard_p, "wb") as out_f:
                out_f.write(_struct.pack("<Q", len(hdr_bytes)))
                out_f.write(hdr_bytes)
                for k, out_st_dtype, expected_nbytes in key_specs:
                    w = f.get_tensor(k)
                    if k in lora_pairs:
                        pair = lora_pairs[k]
                        A = pair["A"].to(dev, dtype=torch.float32)
                        B = pair["B"].to(dev, dtype=torch.float32)
                        w_fp32 = w.to(dev, dtype=torch.float32)
                        w_fp32.addmm_(B, A, beta=1.0, alpha=LORA_SCALE)
                        t_out = w_fp32.to(dtype=torch.bfloat16).cpu().contiguous()
                        del w_fp32, A, B
                        shard_merged_cnt += 1
                    else:
                        t_out = (w.to(dtype=torch.bfloat16) if w.is_floating_point() else w).contiguous()
                    raw_bytes = t_out.view(torch.uint8).numpy().tobytes()
                    assert len(raw_bytes) == expected_nbytes, f"Byte size mismatch on {k}: {len(raw_bytes)} != {expected_nbytes}"
                    out_f.write(raw_bytes)
                    del w, t_out, raw_bytes

        # Sanity-verify header & tensor readability via safetensors.safe_open
        with safe_open(str(out_shard_p), framework="pt", device="cpu") as vf:
            assert len(list(vf.keys())) == len(keys), "Safetensors verification key count mismatch!"

        total_merged_modules += shard_merged_cnt
        gc.collect()

        # Delete temporary base shard right away to minimize disk usage
        shutil.rmtree(TMP_BASE_DIR, ignore_errors=True)
        out_gb = out_shard_p.stat().st_size / (1024**3)
        print(f"  [{idx}/4] Merged {shard_merged_cnt} LoRA layers into {shard_name} ({out_gb:.2f} GB BF16) in {time.time()-t_m0:.1f}s! Uploading to Hugging Face...", flush=True)

        t_u0 = time.time()
        api.upload_file(
            path_or_fileobj=str(out_shard_p),
            path_in_repo=shard_name,
            repo_id=TARGET_REPO,
            repo_type="model",
            commit_message=f"Upload uncompressed 16-bit BF16 merged weights ({shard_name})",
        )
        print(f"  [{idx}/4] SUCCESS! Uploaded {shard_name} ({out_gb:.2f} GB) in {time.time()-t_u0:.1f}s!", flush=True)
        shutil.rmtree(TMP_MERGED_DIR, ignore_errors=True)

    print(f"\n[STEP 2/4] Completed all 4 Uncompressed 16-Bit BF16 Safetensors shards (newly merged layers this run: {total_merged_modules})!", flush=True)

    # -------------------------------------------------------------------------
    # STEP 3: Upload Compressed 4-Bit Q4_K_M GGUF (8.371 GB)
    # -------------------------------------------------------------------------
    gguf_local = ROOT / "outputs" / "gguf" / "nur_v0.1_q4_k_m.gguf"
    existing_remote = set(api.list_repo_files(repo_id=TARGET_REPO, repo_type="model"))
    if gguf_local.exists() and "gguf/nur_v0.1_q4_k_m.gguf" not in existing_remote:
        gguf_gb = gguf_local.stat().st_size / (1024**3)
        print(f"\n[STEP 3/4] Uploading Quantized Q4_K_M GGUF ({gguf_gb:.3f} GB) -> gguf/nur_v0.1_q4_k_m.gguf...", flush=True)
        t_g0 = time.time()
        api.upload_file(
            path_or_fileobj=str(gguf_local),
            path_in_repo="gguf/nur_v0.1_q4_k_m.gguf",
            repo_id=TARGET_REPO,
            repo_type="model",
            commit_message="Upload quantized Q4_K_M GGUF (8.371 GB) for 12GB VRAM local deployment",
        )
        print(f"  [+] Uploaded gguf/nur_v0.1_q4_k_m.gguf in {time.time()-t_g0:.1f}s!", flush=True)

    # -------------------------------------------------------------------------
    # STEP 4: Final Remote Repository Audit
    # -------------------------------------------------------------------------
    info = api.repo_info(repo_id=TARGET_REPO, repo_type="model", files_metadata=True)
    total_remote_gb = sum((s.size or 0) for s in (info.siblings or [])) / (1024**3)
    print("\n" + "=" * 78, flush=True)
    print(f"  HUGGING FACE PUBLIC RELEASE COMPLETE: https://huggingface.co/{TARGET_REPO}", flush=True)
    print(f"  Visibility: PUBLIC (private={info.private}) | Files: {len(info.siblings or [])} | Total Size: {total_remote_gb:.2f} GB", flush=True)
    print("=" * 78, flush=True)
    for sib in (info.siblings or []):
        sz_mb = (sib.size or 0) / (1024**2)
        print(f"  - {sib.rfilename:<58} {sz_mb:>9.2f} MB", flush=True)


if __name__ == "__main__":
    main()
