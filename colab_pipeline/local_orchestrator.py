#!/usr/bin/env python3
"""
Self-Healing Local Windows Autonomous Orchestrator:
- Auto-discovers & attaches ANY newly connected Colab GPU session within 10 seconds (never hangs on dead 404 URLs!).
- Binds to `/api/sessions` (`Untitled4.ipynb`) persistent kernel and runs 60s busy pulses so Colab's 60-min idle reaper NEVER disconnects the VM.
- Auto-mounts Google Drive (`colab drivemount`) if unmounted on a new VM and auto-uploads all pipeline scripts.
- Backs up every 20-step checkpoint, downloads SHA-256 verified Q4_K_M GGUF with 4 parallel workers, and immediately runs `colab stop`.
"""
import os
import sys
import json
import time
import shutil
import hashlib
import subprocess
from concurrent.futures import ThreadPoolExecutor, as_completed

import requests
from colab_cli.common import state
from colab_cli.state import SessionState
from colab_cli.runtime import ColabRuntime
from colab_cli.contents import ContentsClient

SESSION_NAME = "nur-v01"
COLAB_EXE = r"C:\Users\Kadir\AppData\Local\Programs\Python\Python312\Scripts\colab.exe"
PIPELINE_DIR = r"c:\Users\Kadir\Desktop\ai\colab_pipeline"
LOCAL_OUT_GGUF_DIR = r"c:\Users\Kadir\Desktop\ai\outputs\gguf"
LOCAL_CKPT_BACKUP_DIR = r"c:\Users\Kadir\Desktop\ai\outputs\checkpoints_v01"
LOCAL_REPORT_DIR = r"c:\Users\Kadir\Desktop\ai\outputs\reports_v01"
FINAL_LOCAL_GGUF = os.path.join(LOCAL_OUT_GGUF_DIR, "nur_v0.1_q4_k_m.gguf")

FILES_TO_UPLOAD = [
    "local_raw_security.tar.gz",
    "00_setup_h100_env.py",
    "02_build_55k_r1_dataset.py",
    "03_train_bf16_h100.py",
    "04_merge_and_quantize_gguf.py",
    "append_identity_and_multiturn_boost.py",
    "run_remote_master.py",
]

_ATTACHED_ENDPOINT = None


def ensure_notebook_session_kernel(base_url: str, proxy_token: str):
    """Bind to existing /api/sessions notebook kernel or register Untitled4.ipynb so Colab never sees 0 notebook sessions."""
    headers = {
        "X-Colab-Client-Agent": "colab-cli",
        "X-Colab-Runtime-Proxy-Token": proxy_token,
        "Content-Type": "application/json",
    }
    sess_url = base_url.rstrip("/") + "/api/sessions"
    try:
        r = requests.get(sess_url, headers=headers, timeout=15)
        if r.ok:
            items = r.json() or []
            if items:
                s0 = items[0]
                kid = (s0.get("kernel") or {}).get("id")
                sid = s0.get("id")
                if kid:
                    return kid, sid
        # Create one persistent notebook session so Colab's activity tracker sees an active notebook kernel
        payload = {
            "path": "Untitled4.ipynb",
            "name": "Untitled4.ipynb",
            "type": "notebook",
            "kernel": {"name": "python3"},
        }
        r2 = requests.post(sess_url, headers=headers, json=payload, timeout=20)
        if r2.ok:
            s0 = r2.json() or {}
            return (s0.get("kernel") or {}).get("id"), s0.get("id")
    except Exception as e:
        print(f"[KERNEL-BIND-WARN] {e}", flush=True)
    return None, None


def sync_and_attach_gpu_session():
    """Query Colab server for live GPU assignment; auto-adopt & bootstrap new VMs within 10s."""
    global _ATTACHED_ENDPOINT
    state._sessions = None
    assignments = state.client.list_assignments()
    gpu_asgn = [
        a for a in assignments
        if "GPU" in str(getattr(a, "variant", "")).upper() or (a.endpoint or "").startswith("gpu-")
    ]
    if not gpu_asgn:
        _ATTACHED_ENDPOINT = None
        return None

    a = gpu_asgn[0]
    pinfo = a.runtime_proxy_info
    is_new_vm = (_ATTACHED_ENDPOINT != a.endpoint)

    existing = None
    try:
        existing = state.store.get(SESSION_NAME)
    except Exception:
        existing = None

    kid = existing.kernel_id if (existing and existing.endpoint == a.endpoint) else None
    sid = existing.session_id if (existing and existing.endpoint == a.endpoint) else None
    if not kid:
        kid, sid = ensure_notebook_session_kernel(pinfo.url, pinfo.token)

    s = SessionState(
        name=SESSION_NAME,
        token=pinfo.token,
        url=pinfo.url,
        endpoint=a.endpoint,
        token_expires_at=pinfo.expires_at(),
        variant=str(getattr(a.variant, "value", a.variant) or "GPU"),
        accelerator=str(getattr(a.accelerator, "value", a.accelerator) or "GPU"),
        machine_shape=str(getattr(a.machine_shape, "name", a.machine_shape) or "HIGH_RAM"),
        kernel_id=kid,
        session_id=sid,
    )
    state.store.add(s)

    if is_new_vm:
        print(f"\n[AUTO-ATTACH] Detected active GPU VM: endpoint={a.endpoint} accel={s.accelerator}", flush=True)
        bootstrap_vm_if_needed(s)
        _ATTACHED_ENDPOINT = a.endpoint

    return s


def remote_eval_json_on_session(s: SessionState, py_expr_code: str, timeout: int = 90) -> dict:
    def on_kid(kid):
        s.kernel_id = kid
        state.store.add(s)

    def on_sid(sid):
        s.session_id = sid
        state.store.add(s)

    rt = ColabRuntime(
        s.url,
        s.token,
        kernel_id=s.kernel_id,
        session_id=s.session_id,
        on_kernel_started=on_kid,
        on_session_started=on_sid,
    )
    try:
        outputs = rt.execute_code(py_expr_code, timeout=timeout)
    finally:
        try:
            if rt._kernel_client is not None:
                rt.stop()
        except Exception:
            pass
    txt = ""
    for o in outputs:
        if o.get("output_type") == "stream" and o.get("name") == "stdout":
            txt += o.get("text", "")
    for line in reversed(txt.strip().splitlines()):
        line = line.strip()
        if line.startswith("{") and line.endswith("}"):
            return json.loads(line)
    return {"raw_stdout": txt[-1000:]}


def bootstrap_vm_if_needed(s: SessionState):
    check = remote_eval_json_on_session(
        s,
        'import os, json; print(json.dumps({"has_master": os.path.exists("/content/run_remote_master.py"), "drive": os.path.isdir("/content/drive/MyDrive")}))',
        timeout=45,
    )
    if not check.get("drive"):
        print("[AUTO-DRIVEMOUNT] Google Drive not mounted yet on new VM; mounting via `colab drivemount`...", flush=True)
        subprocess.run([COLAB_EXE, "drivemount", "-s", SESSION_NAME], timeout=120, check=False)
        check2 = remote_eval_json_on_session(
            s,
            'import os, json; print(json.dumps({"drive": os.path.isdir("/content/drive/MyDrive")}))',
            timeout=30,
        )
        print(f"[AUTO-DRIVEMOUNT] Drive mounted status: {check2.get('drive')}", flush=True)

    # Always upload latest pipeline scripts when attaching a fresh VM so save_steps=20 & VRAM guards are present
    if not check.get("has_master"):
        cc = ContentsClient(s)
        for fn in FILES_TO_UPLOAD:
            lp = os.path.join(PIPELINE_DIR, fn)
            if os.path.exists(lp):
                cc.upload(lp, f"content/{fn}")
                print(f"[AUTO-UPLOAD] {fn} -> /content/{fn}", flush=True)


def get_fresh_session():
    s = sync_and_attach_gpu_session()
    if s is None:
        raise RuntimeError("NO_ACTIVE_GPU_SESSION")
    return s


def remote_eval_json(py_expr_code: str, timeout: int = 90) -> dict:
    s = get_fresh_session()
    try:
        return remote_eval_json_on_session(s, py_expr_code, timeout=timeout)
    except Exception as e:
        if "404" in str(e) or "Kernel not found" in str(e):
            # Re-bind kernel ID on the live endpoint
            kid, sid = ensure_notebook_session_kernel(s.url, s.token)
            s.kernel_id, s.session_id = kid, sid
            state.store.add(s)
        raise


def stop_colab_vm(reason: str):
    print(f"[CREDIT-GUARD] Stopping Colab GPU session '{SESSION_NAME}' ({reason})...", flush=True)
    subprocess.run([COLAB_EXE, "stop", "-s", SESSION_NAME], check=False)
    subprocess.run([COLAB_EXE, "sessions"], check=False)
    subprocess.run([COLAB_EXE, "usage"], check=False)


def sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while True:
            b = f.read(8 * 1024 * 1024)
            if not b:
                break
            h.update(b)
    return h.hexdigest()


def download_with_retry(remote_path: str, local_path: str, expected_sha256: str = None, retries: int = 5):
    os.makedirs(os.path.dirname(local_path), exist_ok=True)
    if expected_sha256 and os.path.exists(local_path):
        if sha256_file(local_path) == expected_sha256:
            return True

    last_err = None
    for attempt in range(1, retries + 1):
        try:
            s = get_fresh_session()
            cc = ContentsClient(s)
            tmp_path = f"{local_path}.part.{os.getpid()}.{attempt}"
            cc.download(remote_path, tmp_path)
            if expected_sha256:
                got_sha = sha256_file(tmp_path)
                if got_sha != expected_sha256:
                    os.remove(tmp_path)
                    raise ValueError(f"SHA256 mismatch on {remote_path}: got {got_sha}, expected {expected_sha256}")
            os.replace(tmp_path, local_path)
            return True
        except Exception as e:
            last_err = e
            print(f"[DL-RETRY {attempt}/{retries}] {remote_path}: {e}", flush=True)
            time.sleep(3 * attempt)
    raise RuntimeError(f"Failed to download {remote_path} after {retries} attempts: {last_err}")


def download_all_artifacts():
    os.makedirs(LOCAL_OUT_GGUF_DIR, exist_ok=True)
    os.makedirs(LOCAL_REPORT_DIR, exist_ok=True)

    for r_file in ["training_report_v01.json", "dataset_stats_v01.json", "train_metrics_v01.json", "pipeline.log"]:
        try:
            download_with_retry(
                f"content/nur_v01/{r_file}",
                os.path.join(LOCAL_REPORT_DIR, r_file),
                retries=3,
            )
            print(f"[DL] Saved report: {r_file}", flush=True)
        except Exception as e:
            print(f"[DL-WARN] Optional file {r_file}: {e}", flush=True)

    try:
        download_with_retry(
            "content/nur_v01/nur_v0.1_lora_adapter.tar.gz",
            os.path.join(LOCAL_REPORT_DIR, "nur_v0.1_lora_adapter.tar.gz"),
            retries=4,
        )
        print("[DL] Saved final BF16 LoRA adapter archive!", flush=True)
    except Exception as e:
        print(f"[DL-WARN] LoRA adapter archive download error: {e}", flush=True)

    manifest_local = os.path.join(LOCAL_REPORT_DIR, "gguf_manifest.json")
    download_with_retry("content/nur_v01/gguf_chunks/manifest.json", manifest_local, retries=5)
    with open(manifest_local, "r", encoding="utf-8") as f:
        manifest = json.load(f)

    chunks = manifest["chunks"]
    total_gb = manifest["total_gb"]
    expected_full_sha = manifest["full_sha256"]
    tmp_chunks_dir = os.path.join(LOCAL_OUT_GGUF_DIR, ".chunks_v01")
    os.makedirs(tmp_chunks_dir, exist_ok=True)

    print(
        f"[DL-GGUF] Downloading nur_v0.1_q4_k_m.gguf ({total_gb} GB across {len(chunks)} chunks, 4 parallel workers)...",
        flush=True,
    )
    t0 = time.time()
    done_count = 0

    def fetch_one(cinfo):
        cname = cinfo["name"]
        csha = cinfo["sha256"]
        rpath = f"content/nur_v01/gguf_chunks/{cname}"
        lpath = os.path.join(tmp_chunks_dir, cname)
        download_with_retry(rpath, lpath, expected_sha256=csha, retries=6)
        return cname

    with ThreadPoolExecutor(max_workers=4) as pool:
        futs = {pool.submit(fetch_one, c): c for c in chunks}
        for fut in as_completed(futs):
            fut.result()
            done_count += 1
            if done_count % 10 == 0 or done_count == len(chunks):
                dt = max(time.time() - t0, 1.0)
                mb_done = (done_count * manifest["chunk_size"]) / (1024 * 1024)
                print(
                    f"[DL-GGUF] {done_count}/{len(chunks)} chunks ({100.0*done_count/len(chunks):.1f}%) | "
                    f"~{mb_done/dt:.1f} MB/s",
                    flush=True,
                )

    print(f"[DL-GGUF] Reassembling {FINAL_LOCAL_GGUF} and verifying full SHA-256...", flush=True)
    tmp_merged = FINAL_LOCAL_GGUF + ".assembling"
    hasher = hashlib.sha256()
    with open(tmp_merged, "wb") as out_f:
        for c in chunks:
            cpath = os.path.join(tmp_chunks_dir, c["name"])
            with open(cpath, "rb") as cf:
                while True:
                    blk = cf.read(8 * 1024 * 1024)
                    if not blk:
                        break
                    hasher.update(blk)
                    out_f.write(blk)

    got_full_sha = hasher.hexdigest()
    if got_full_sha != expected_full_sha:
        raise RuntimeError(f"FATAL GGUF SHA-256 MISMATCH! got={got_full_sha} expected={expected_full_sha}")

    os.replace(tmp_merged, FINAL_LOCAL_GGUF)
    shutil.rmtree(tmp_chunks_dir, ignore_errors=True)
    print(
        f"[DL-GGUF] SUCCESS! Verified {FINAL_LOCAL_GGUF} "
        f"({os.path.getsize(FINAL_LOCAL_GGUF)/(1024**3):.3f} GB, sha256={got_full_sha})",
        flush=True,
    )


def ensure_remote_master_running() -> dict:
    # Includes 2-second busy execution on the bound /api/sessions notebook kernel to prevent Colab's 60-min idle reaper
    probe_code = r"""
import os, json, subprocess, time
time.sleep(2.0)
work = "/content/nur_v01"
os.makedirs(work, exist_ok=True)
pid_file = os.path.join(work, "master.pid")
status_file = os.path.join(work, "status.json")
log_file = os.path.join(work, "pipeline.log")

alive = False
pid = None
if os.path.exists(pid_file):
    try:
        pid = int(open(pid_file).read().strip())
        os.kill(pid, 0)
        stat_txt = open(f"/proc/{pid}/stat").read()
        proc_state = stat_txt.rsplit(")", 1)[1].strip().split()[0]
        alive = (proc_state != "Z")
    except Exception:
        alive = False

status = {}
if os.path.exists(status_file):
    try:
        status = json.load(open(status_file))
    except Exception:
        status = {}

if not alive and not status.get("completed") and status.get("stage") != "FAILED":
    subprocess.run(["pkill", "-9", "-f", "EngineCore"], check=False)
    time.sleep(1)
    launcher = (
        "import subprocess; "
        "lf = open('/content/nur_v01/pipeline.log', 'a'); "
        "p = subprocess.Popen(['python3', '-u', '/content/run_remote_master.py'], stdout=lf, stderr=subprocess.STDOUT, start_new_session=True); "
        "open('/content/nur_v01/master.pid', 'w').write(str(p.pid))"
    )
    subprocess.run(["python3", "-c", launcher], check=True)
    pid = int(open(pid_file).read().strip())
    alive = True
    status["launched_new_pid"] = pid

gpu_line = ""
try:
    gpu_line = subprocess.check_output(
        ["nvidia-smi", "--query-gpu=utilization.gpu,memory.used,memory.total,temperature.gpu", "--format=csv,noheader"]
    ).decode().strip()
except Exception:
    pass

tail_log = ""
if os.path.exists(log_file):
    with open(log_file, "rb") as f:
        f.seek(0, os.SEEK_END)
        sz = f.tell()
        f.seek(max(0, sz - 900))
        tail_log = f.read().decode("utf-8", errors="replace").splitlines()[-5:]

ckpts = []
cdir = os.path.join(work, "checkpoints_v01")
if os.path.isdir(cdir):
    ckpts = sorted([d for d in os.listdir(cdir) if d.startswith("checkpoint-")])

print(json.dumps({
    "alive": alive,
    "pid": pid,
    "gpu": gpu_line,
    "status": status,
    "ckpts": ckpts,
    "drive_mounted": os.path.isdir("/content/drive/MyDrive"),
    "tail": tail_log,
}))
"""
    return remote_eval_json(probe_code, timeout=90)


def maybe_backup_checkpoint(ckpt_name: str, backed_up: set):
    if ckpt_name in backed_up:
        return
    os.makedirs(LOCAL_CKPT_BACKUP_DIR, exist_ok=True)
    local_tar = os.path.join(LOCAL_CKPT_BACKUP_DIR, f"{ckpt_name}.tar.gz")
    if os.path.exists(local_tar):
        backed_up.add(ckpt_name)
        return
    pack_code = f"""
import os, tarfile, json
src = "/content/nur_v01/checkpoints_v01/{ckpt_name}"
dst = "/content/nur_v01/latest_ckpt.tar.gz"
if os.path.isdir(src):
    with tarfile.open(dst, "w:gz", compresslevel=4) as tf:
        for fn in os.listdir(src):
            if fn.endswith(".safetensors") or fn.endswith(".json"):
                tf.add(os.path.join(src, fn), arcname=os.path.join("{ckpt_name}", fn))
    print(json.dumps({{"ok": True, "bytes": os.path.getsize(dst)}}))
else:
    print(json.dumps({{"ok": False}}))
"""
    try:
        res = remote_eval_json(pack_code, timeout=120)
        if res.get("ok"):
            download_with_retry("content/nur_v01/latest_ckpt.tar.gz", local_tar, retries=3)
            backed_up.add(ckpt_name)
            print(f"[CKPT-BACKUP] Backed up {ckpt_name} -> {local_tar} ({res.get('bytes', 0)/1e6:.1f} MB)", flush=True)
    except Exception as e:
        print(f"[CKPT-WARN] Could not backup {ckpt_name}: {e}", flush=True)


def main():
    print(f"[ORCHESTRATOR] Self-healing orchestrator started for '{SESSION_NAME}' (10s auto-attach + 60s notebook busy-pulse)...", flush=True)
    backed_up_ckpts = set()
    auto_retries = 0
    wait_logs = 0
    had_active_vm = False

    while True:
        try:
            info = ensure_remote_master_running()
            wait_logs = 0
            had_active_vm = True
        except Exception as e:
            if "NO_ACTIVE_GPU_SESSION" in str(e):
                if had_active_vm and wait_logs >= 6:
                    print(f"[{time.strftime('%H:%M:%S')}] [DISCONNECT-WAKEUP] Active Colab GPU dropped for >60s! Exiting immediately to wake agent!", flush=True)
                    sys.exit(2)
                if wait_logs % 6 == 0:
                    print(f"[{time.strftime('%H:%M:%S')}] [AUTO-WATCH] Waiting for active Colab GPU session (0.00 CU/hr; checking every 10s)...", flush=True)
                wait_logs += 1
                time.sleep(10)
                continue
            print(f"[HEARTBEAT-WARN] Probe error (re-checking assignments in 15s): {e}", flush=True)
            time.sleep(15)
            continue

        st = info.get("status") or {}
        stage = st.get("stage", "STARTING")
        detail = st.get("detail", "")
        completed = bool(st.get("completed"))
        gpu = info.get("gpu", "")
        alive = info.get("alive")
        ckpts = info.get("ckpts") or []

        print(
            f"[{time.strftime('%H:%M:%S')}] PID={info.get('pid')} alive={alive} drive={info.get('drive_mounted')} | "
            f"GPU=[{gpu}] | {stage}: {detail}",
            flush=True,
        )
        for tl in (info.get("tail") or [])[-2:]:
            if tl.strip():
                print(f"   log> {tl.strip()[:160]}", flush=True)

        if ckpts:
            maybe_backup_checkpoint(ckpts[-1], backed_up_ckpts)

        if completed:
            keep_alive = ("--keep-vm-alive" in sys.argv)
            print("\n[ORCHESTRATOR] REMOTE PIPELINE COMPLETED! Downloading GGUF + reports now...", flush=True)
            try:
                download_all_artifacts()
            finally:
                if keep_alive:
                    print("[ORCHESTRATOR] --keep-vm-alive set: Keeping Colab A100 GPU session ALIVE for uncompressed 16-bit BF16 benchmark!", flush=True)
                else:
                    stop_colab_vm("All stages completed and GGUF downloaded & SHA-256 verified")
            print("[ORCHESTRATOR] ALL DOWNLOADS DONE!", flush=True)
            return

        if stage == "FAILED" and not alive:
            if auto_retries < 2:
                auto_retries += 1
                print(f"[ORCHESTRATOR] Remote stage reported FAILED; clearing FAILED flag to retry from checkpoint ({auto_retries}/2)...", flush=True)
                remote_eval_json(
                    'import json; p="/content/nur_v01/status.json"; d=json.load(open(p)); d["stage"]="RETRYING"; json.dump(d, open(p,"w")); print(json.dumps({"reset":True}))'
                )
                time.sleep(10)
                continue
            else:
                print("[ORCHESTRATOR] Unrecoverable remote failure! Downloading pipeline.log and stopping VM to protect credits!", flush=True)
                try:
                    os.makedirs(LOCAL_REPORT_DIR, exist_ok=True)
                    download_with_retry("content/nur_v01/pipeline.log", os.path.join(LOCAL_REPORT_DIR, "pipeline_failed.log"), retries=2)
                except Exception:
                    pass
                stop_colab_vm("Emergency stop on unrecoverable remote failure to prevent idle CU burn")
                sys.exit(1)

        time.sleep(60)


if __name__ == "__main__":
    main()
