import py_compile
from colab_cli.common import state
from colab_cli.contents import ContentsClient
from colab_cli.runtime import ColabRuntime

py_compile.compile(r"c:\Users\Kadir\Desktop\ai\colab_pipeline\02_build_55k_r1_dataset.py", doraise=True)
s = state.get_session("nur-v01")
cc = ContentsClient(s)
cc.upload(r"c:\Users\Kadir\Desktop\ai\colab_pipeline\02_build_55k_r1_dataset.py", "content/02_build_55k_r1_dataset.py")
print("Uploaded tuned 02_build_55k_r1_dataset.py (focused <think>, max_tokens=3072, chunk=1536)!")

rt = ColabRuntime(s.url, s.token, kernel_id=s.kernel_id, session_id=s.session_id)
hot_code = """
import os, random, time, subprocess

subprocess.run(['pkill', '-9', '-f', '02_build_55k_r1_dataset.py'], check=False)
subprocess.run(['pkill', '-9', '-f', 'run_remote_master.py'], check=False)
time.sleep(2)

# Shuffle queue on disk so Go, Rust, C, C++, Python, Multi-Turn, SAT/UNSAT & Nur v0.1 Identity interleave evenly
qp = '/content/nur_v01/data_buckets/vllm_tasks_queue.jsonl'
lines = [l for l in open(qp, 'rb') if l.strip()]
random.Random(202604).shuffle(lines)
with open(qp, 'wb') as f:
    f.writelines(lines)

saved_synth = sum(1 for l in open('/content/nur_v01/data_buckets/vllm_synthesized_acd.jsonl', 'rb') if l.strip())

lf = open('/content/nur_v01/pipeline.log', 'a')
lf.write(f'\\n=== TUNED vLLM: max_tokens=3072 + focused <think> + chunk=1536 (resuming from {saved_synth} saved) ===\\n')
lf.flush()
p = subprocess.Popen(['python3', '-u', '/content/run_remote_master.py'], stdout=lf, stderr=subprocess.STDOUT, start_new_session=True)
open('/content/nur_v01/master.pid', 'w').write(str(p.pid))
print(f'Restarted Master PID={p.pid} | Preserved {saved_synth} synthesized + 60,500 Bucket B rows!')
"""
for o in rt.execute_code(hot_code, timeout=60):
    if o.get("text"):
        print(o["text"].strip())
rt.stop()
