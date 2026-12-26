#!/usr/bin/env python3
"""
Passive read-only Colab session watcher:
Checks `state.client.list_assignments()` every 90s (zero /assign calls, 0.00 CU/hr burn).
As soon as the user clicks Connect on a GPU runtime in their browser (H100 / G4 / A100),
adopts the assignment as `nur-v01` and uploads all verified pipeline scripts & raw data.
"""
import os
import time
from colab_cli.common import state
from colab_cli.state import SessionState
from colab_cli.contents import ContentsClient
from colab_cli.runtime import ColabRuntime

PIPELINE_DIR = r"c:\Users\Kadir\Desktop\ai\colab_pipeline"
FILES_TO_UPLOAD = [
    "local_raw_security.tar.gz",
    "00_setup_h100_env.py",
    "02_build_55k_r1_dataset.py",
    "03_train_bf16_h100.py",
    "04_merge_and_quantize_gguf.py",
    "append_identity_and_multiturn_boost.py",
    "run_remote_master.py",
]


def main():
    print("[WATCHER] Waiting for user browser GPU connection on Colab (0.00 CU/hr while idle)...", flush=True)
    while True:
        try:
            state._sessions = None
            assignments = state.client.list_assignments()
            gpu_asgn = [
                a for a in assignments
                if "GPU" in str(getattr(a, "variant", "")).upper() or (a.endpoint or "").startswith("gpu-")
            ]
            if gpu_asgn:
                a = gpu_asgn[0]
                pinfo = a.runtime_proxy_info
                s = SessionState(
                    name="nur-v01",
                    token=pinfo.token,
                    url=pinfo.url,
                    endpoint=a.endpoint,
                    token_expires_at=pinfo.expires_at(),
                    variant=str(getattr(a.variant, "value", a.variant) or "GPU"),
                    accelerator=str(getattr(a.accelerator, "value", a.accelerator) or "GPU"),
                    machine_shape=str(getattr(a.machine_shape, "name", a.machine_shape) or "HIGH_RAM"),
                )
                # Bind to existing kernel if one is open in the notebook tab
                def on_kid(kid):
                    s.kernel_id = kid
                    state.store.add(s)

                def on_sid(sid):
                    s.session_id = sid
                    state.store.add(s)

                state.store.add(s)
                rt = ColabRuntime(
                    s.url, s.token,
                    kernel_id=s.kernel_id, session_id=s.session_id,
                    on_kernel_started=on_kid, on_session_started=on_sid,
                )
                try:
                    outs = rt.execute_code(
                        "import os, subprocess; "
                        "print('GPU:', subprocess.check_output(['nvidia-smi', '--query-gpu=name,memory.total', '--format=csv,noheader'], text=True).strip()); "
                        "print('DRIVE_MOUNTED:', os.path.isdir('/content/drive/MyDrive'))",
                        timeout=60,
                    )
                    for o in outs:
                        if o.get("text"):
                            print(o["text"], end="", flush=True)
                finally:
                    rt.stop()

                cc = ContentsClient(s)
                for fn in FILES_TO_UPLOAD:
                    local_p = os.path.join(PIPELINE_DIR, fn)
                    if os.path.exists(local_p):
                        cc.upload(local_p, f"content/{fn}")
                        print(f"[UPLOADED] {fn}", flush=True)

                print(f"[WATCHER] SESSION_ATTACHED_AND_UPLOADED_OK: endpoint={a.endpoint} accel={a.accelerator}", flush=True)
                return
        except Exception as e:
            print(f"[WATCHER-WARN] {e}", flush=True)

        time.sleep(90)


if __name__ == "__main__":
    main()
