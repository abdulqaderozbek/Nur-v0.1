import os, json, subprocess

p = "/content/nur_v01/status.json"
d = json.load(open(p))
d["stage"] = "STAGE_2_BLACKWELL_RUNNING"
d["detail"] = "Clean 98GB VRAM verified; launching Native Blackwell cu130 BF16 SDPA (batch=64)..."
d.pop("error", None)
json.dump(d, open(p, "w"), indent=2)

# Check if expand_bucket_b_to_60k.py is still running or completed
b_cnt = sum(1 for l in open("/content/nur_v01/data_buckets/bucket_b_671b_r1.jsonl", "rb") if l.strip())
exp_running = subprocess.run(["pgrep", "-f", "expand_bucket_b_to_60k.py"], capture_output=True).returncode == 0
if b_cnt < 60000 and not exp_running:
    lf = open("/content/nur_v01/expand_b.log", "a")
    subprocess.Popen(["python3", "-u", "/content/expand_bucket_b_to_60k.py"], stdout=lf, stderr=subprocess.STDOUT, start_new_session=True)
    exp_running = True

gpu_clean = subprocess.check_output(
    ["nvidia-smi", "--query-gpu=utilization.gpu,memory.used,memory.total", "--format=csv,noheader"]
).decode().strip()
print(json.dumps({"vram_before_launch": gpu_clean, "bucket_b_lines": b_cnt, "expander_running": exp_running}))
