import subprocess
import json
import collections

check_code = """
import inspect
from vllm.engine.arg_utils import EngineArgs
sig = inspect.signature(EngineArgs.__init__)
keys = ['model', 'dtype', 'gpu_memory_utilization', 'max_model_len', 'enable_prefix_caching', 'max_num_seqs', 'trust_remote_code']
print('Valid EngineArgs:', [k for k in keys if k in sig.parameters])
"""
print(subprocess.check_output(["/content/venv_vllm/bin/python", "-c", check_code]).decode().strip())

cnt = collections.Counter()
lcnt = collections.Counter()
with open("/content/nur_v01/data_buckets/vllm_tasks_queue.jsonl") as f:
    for line in f:
        r = json.loads(line)
        cnt[r["source"]] += 1
        lcnt[r["lang"]] += 1
print("Queue sources:", dict(cnt))
print("Queue langs:", dict(lcnt))
