import py_compile
from colab_cli.common import state
from colab_cli.contents import ContentsClient
from colab_cli.runtime import ColabRuntime

py_compile.compile(r"c:\Users\Kadir\Desktop\ai\colab_pipeline\03_train_bf16_h100.py", doraise=True)
s = state.get_session("nur-v01")
cc = ContentsClient(s)
cc.upload(r"c:\Users\Kadir\Desktop\ai\colab_pipeline\03_train_bf16_h100.py", "content/03_train_bf16_h100.py")
print("[1] Uploaded 03_train_bf16_h100.py (num_train_epochs=1.5, r=64, alpha=128)!")

audit_code = """
import os, json, shutil, subprocess, time

# 1. Google Drive mount check
gdrive_root = "/content/drive/MyDrive"
gdrive_ok = os.path.isdir(gdrive_root)
gdrive_free_gb = None
if gdrive_ok:
    bdir = os.path.join(gdrive_root, "Nur_v0.1_Cloud_Backup")
    os.makedirs(bdir, exist_ok=True)
    with open(os.path.join(bdir, "nur_v01_cloud_backup_ready.txt"), "w") as f:
        f.write(f"Nur v0.1 Cloud Backup Active at {time.ctime()}\\n")
    gdrive_free_gb = round(shutil.disk_usage(gdrive_root).free / (1024**3), 1)

# 2. Dataset file line counts on NVMe disk
def lines_cnt(p):
    if not os.path.exists(p): return 0
    with open(p, "rb") as f: return sum(1 for l in f if l.strip())

b_cnt = lines_cnt("/content/nur_v01/data_buckets/bucket_b_671b_r1.jsonl")
q_cnt = lines_cnt("/content/nur_v01/data_buckets/vllm_tasks_queue.jsonl")
s_cnt = lines_cnt("/content/nur_v01/data_buckets/vllm_synthesized_acd.jsonl")

# Sample check on synthesized file if >= 1
sample_think_ok = None
if s_cnt > 0:
    with open("/content/nur_v01/data_buckets/vllm_synthesized_acd.jsonl", "r", encoding="utf-8") as f:
        r0 = json.loads(f.readline())
        a0 = r0["messages"][-1]["content"]
        sample_think_ok = ("<think>" in a0 and "</think>" in a0)

# 3. GPU & RAM & Disk telemetry
gpu_info = subprocess.check_output(
    ["nvidia-smi", "--query-gpu=name,utilization.gpu,memory.used,memory.total,power.draw,temperature.gpu", "--format=csv,noheader"]
).decode().strip()

mem_avail_gb = 0.0
for line in open("/proc/meminfo"):
    if line.startswith("MemAvailable:"):
        mem_avail_gb = round(int(line.split()[1]) / (1024**2), 1)

disk_free_gb = round(shutil.disk_usage("/content").free / (1024**3), 1)

# 4. Verify exact hyperparameters inside remote /content/03_train_bf16_h100.py
train_src = open("/content/03_train_bf16_h100.py", encoding="utf-8").read()
checks = {
    "epochs_1_5": "num_train_epochs=1.5" in train_src,
    "no_epochs_2_or_3": ("num_train_epochs=2" not in train_src and "num_train_epochs=3" not in train_src),
    "lora_r_64": "r=64," in train_src,
    "lora_alpha_128": "lora_alpha=128," in train_src,
    "bf16_native": "torch_dtype=torch.bfloat16" in train_src and "load_in_4bit" not in train_src,
    "ctx_8192": "MAX_SEQ_LEN = 8192" in train_src,
    "gdrive_hook": "Nur_v0.1_Cloud_Backup" in train_src,
}

# 5. Master PID alive check
pid = int(open("/content/nur_v01/master.pid").read().strip())
pid_alive = True
try:
    os.kill(pid, 0)
except Exception:
    pid_alive = False

status = json.load(open("/content/nur_v01/status.json"))

print(json.dumps({
    "master_pid": pid,
    "master_alive": pid_alive,
    "gdrive_mounted_and_writable": gdrive_ok,
    "gdrive_free_gb": gdrive_free_gb,
    "bucket_b_671b_on_disk": b_cnt,
    "gpu_synth_queue_on_disk": q_cnt,
    "gpu_synthesized_so_far": s_cnt,
    "sample_think_tag_verified": sample_think_ok,
    "gpu_live": gpu_info,
    "ram_available_gb": mem_avail_gb,
    "nvme_disk_free_gb": disk_free_gb,
    "train_script_verified": checks,
    "remote_status": status,
}, indent=2, ensure_ascii=False))
"""

rt = ColabRuntime(s.url, s.token, kernel_id=s.kernel_id, session_id=s.session_id)
for o in rt.execute_code(audit_code, timeout=45):
    if o.get("text"):
        print(o["text"].strip())
rt.stop()
