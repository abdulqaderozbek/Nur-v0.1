from colab_cli.common import state
from colab_cli.runtime import ColabRuntime

s = state.get_session("nur-v01")
rt = ColabRuntime(s.url, s.token, kernel_id=s.kernel_id, session_id=s.session_id)
code = """
import os, json, collections

gd = "/content/drive/MyDrive/Nur_v0.1_Cloud_Backup/dataset_v01"
print("GDRIVE_EXISTS:", os.path.isdir(gd), "FILES:", os.listdir(gd) if os.path.isdir(gd) else [])
if os.path.exists(gd + "/vllm_synthesized_acd.jsonl"):
    print("GDRIVE_SYNTH_LINES:", sum(1 for _ in open(gd + "/vllm_synthesized_acd.jsonl")))

b_lines = sum(1 for _ in open("/content/nur_v01/data_buckets/bucket_b_671b_r1.jsonl"))
s_lines = sum(1 for _ in open("/content/nur_v01/data_buckets/vllm_synthesized_acd.jsonl"))
print("LOCAL_BUCKET_B_LINES:", b_lines, "LOCAL_SYNTH_LINES:", s_lines)

sc = collections.Counter()
lc = collections.Counter()
with open("/content/nur_v01/data_buckets/vllm_tasks_queue.jsonl") as f:
    for line in f:
        if not line.strip(): continue
        r = json.loads(line)
        sc[r["source"]] += 1
        lc[r["lang"]] += 1
print("QUEUE_SOURCES:", dict(sc))
print("QUEUE_LANGS:", dict(lc))
"""
try:
    for o in rt.execute_code(code, timeout=45):
        if o.get("text"):
            print(o["text"], end="")
finally:
    rt.stop()
