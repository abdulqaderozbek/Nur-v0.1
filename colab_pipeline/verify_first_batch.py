import os, json, time, subprocess

lf = open("/content/nur_v01/pipeline.log", "a")
p = subprocess.Popen(
    ["python3", "-u", "/content/run_remote_master.py"],
    stdout=lf,
    stderr=subprocess.STDOUT,
    start_new_session=True,
)
open("/content/nur_v01/master.pid", "w").write(str(p.pid))
print("Launched master PID:", p.pid, flush=True)

synth_file = "/content/nur_v01/data_buckets/vllm_synthesized_acd.jsonl"
for step in range(24):
    time.sleep(5)
    alive = True
    try:
        os.kill(p.pid, 0)
    except Exception:
        alive = False
    gpu = subprocess.check_output(
        ["nvidia-smi", "--query-gpu=utilization.gpu,memory.used,memory.total,power.draw", "--format=csv,noheader"]
    ).decode().strip()
    scnt = 0
    if os.path.exists(synth_file):
        with open(synth_file, "rb") as f:
            scnt = sum(1 for l in f if l.strip())
    st = json.load(open("/content/nur_v01/status.json"))
    print(f"[t={5*(step+1)}s] alive={alive} | GPU=[{gpu}] | stage={st.get('stage')} | synth_written={scnt}", flush=True)
    if scnt > 0 or not alive or st.get("stage") == "FAILED":
        break

if os.path.exists(synth_file) and scnt > 0:
    r0 = json.loads(open(synth_file, encoding="utf-8").readline())
    a0 = r0["messages"][-1]["content"]
    print("FIRST_BATCH_VERIFIED! <think> ok:", "<think>" in a0 and "</think>" in a0, "| sample len:", len(a0), flush=True)
