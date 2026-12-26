from colab_cli.common import state
from colab_cli.runtime import ColabRuntime

s = state.get_session("nur-v01")
rt = ColabRuntime(s.url, s.token, kernel_id=s.kernel_id, session_id=s.session_id)
code = """
import subprocess, os
print('GPU PROCS:', subprocess.check_output(['nvidia-smi']).decode()[-800:])
print('PS:', subprocess.check_output(['ps', '-ef']).decode())
print('SYNTH LINES:', sum(1 for l in open('/content/nur_v01/data_buckets/vllm_synthesized_acd.jsonl', 'rb') if l.strip()))
print('LOG TAIL:\n', ''.join(open('/content/nur_v01/pipeline.log', encoding='utf-8', errors='replace').readlines()[-30:]))
"""
for o in rt.execute_code(code, timeout=30):
    if o.get("text"):
        print(o["text"].strip())
rt.stop()
