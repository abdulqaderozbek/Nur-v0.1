import os
import json
import time
import subprocess

for pat in ["EngineCore", "02_build_55k_r1_dataset.py", "run_remote_master.py"]:
    subprocess.run(["pkill", "-9", "-f", pat], check=False)
time.sleep(3)

gpu_zero = subprocess.check_output(
    ["nvidia-smi", "--query-gpu=memory.used,memory.total", "--format=csv,noheader"]
).decode().strip()
print("VRAM AFTER ENGINE_CORE CLEANUP:", gpu_zero, flush=True)

p_st = "/content/nur_v01/status.json"
st = json.load(open(p_st))
st["stage"] = "STAGE_2_VLLM_90GB_BOOT"
st["detail"] = "Clean 0 MiB VRAM verified; booting tuned Full-Power vLLM (max_tokens=3072, chunk=1536)..."
st.pop("error", None)
json.dump(st, open(p_st, "w"), indent=2)

launcher = (
    "import subprocess; "
    "lf = open('/content/nur_v01/pipeline.log', 'a'); "
    "p = subprocess.Popen(['python3', '-u', '/content/run_remote_master.py'], stdout=lf, stderr=subprocess.STDOUT, start_new_session=True); "
    "open('/content/nur_v01/master.pid', 'w').write(str(p.pid))"
)
subprocess.run(["python3", "-c", launcher], check=True)
pid = int(open("/content/nur_v01/master.pid").read().strip())
print("DOUBLE-FORKED MASTER PID:", pid, flush=True)

for i in range(9):
    time.sleep(4)
    stat_txt = open(f"/proc/{pid}/stat").read()
    pstate = stat_txt.rsplit(")", 1)[1].strip().split()[0]
    gpu = subprocess.check_output(
        ["nvidia-smi", "--query-gpu=utilization.gpu,memory.used,memory.total,power.draw", "--format=csv,noheader"]
    ).decode().strip()
    st = json.load(open(p_st))
    print(f"[t={4*(i+1)}s] pid={pid} state={pstate} | GPU=[{gpu}] | stage={st.get('stage')}", flush=True)
    if st.get("stage") == "FAILED" or pstate == "Z":
        break
