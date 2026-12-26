import os
from colab_cli.common import state
from colab_cli.state import SessionState
from colab_cli.contents import ContentsClient
from colab_cli.runtime import ColabRuntime

assignments = state.client.list_assignments()
print("ASSIGNMENTS:", [(a.endpoint, str(a.variant), str(a.accelerator), str(a.machine_shape)) for a in assignments])
assert assignments, "No active assignments found!"
a = assignments[0]
pinfo = a.runtime_proxy_info
s = SessionState(
    name="nur-v01",
    token=pinfo.token,
    url=pinfo.url,
    endpoint=a.endpoint,
    token_expires_at=pinfo.expires_at(),
    variant=str(getattr(a.variant, "value", a.variant)),
    accelerator=str(getattr(a.accelerator, "value", a.accelerator)),
    machine_shape=str(getattr(a.machine_shape, "name", a.machine_shape)),
)

def on_kid(kid):
    s.kernel_id = kid
    state.store.add(s)

def on_sid(sid):
    s.session_id = sid
    state.store.add(s)

state.store.add(s)
rt = ColabRuntime(s.url, s.token, on_kernel_started=on_kid, on_session_started=on_sid)
try:
    outs = rt.execute_code(
        "import os, shutil, subprocess, torch\n"
        "print('GPU_CSV:', subprocess.check_output(['nvidia-smi', '--query-gpu=name,memory.total,power.limit', '--format=csv,noheader'], text=True).strip())\n"
        "print('CPU_COUNT:', os.cpu_count())\n"
        "print('RAM_GB:', round(os.sysconf('SC_PAGE_SIZE')*os.sysconf('SC_PHYS_PAGES')/(1024**3), 1))\n"
        "print('DISK_FREE_GB:', round(shutil.disk_usage('/content').free/(1024**3), 1))\n"
        "print('DRIVE_MOUNTED:', os.path.isdir('/content/drive/MyDrive'))\n"
        "print('TORCH:', torch.__version__, 'CC:', torch.cuda.get_device_capability(0))\n",
        timeout=60,
    )
    for o in outs:
        if o.get("text"):
            print(o["text"], end="")
finally:
    rt.stop()
