import py_compile
from colab_cli.common import state
from colab_cli.contents import ContentsClient
from colab_cli.runtime import ColabRuntime

files = [
    (r"c:\Users\Kadir\Desktop\ai\colab_pipeline\02_build_55k_r1_dataset.py", "content/02_build_55k_r1_dataset.py"),
    (r"c:\Users\Kadir\Desktop\ai\colab_pipeline\expand_bucket_b_to_60k.py", "content/expand_bucket_b_to_60k.py"),
]
for lp, _ in files:
    py_compile.compile(lp, doraise=True)

s = state.get_session("nur-v01")
cc = ContentsClient(s)
for lp, rp in files:
    cc.upload(lp, rp)
    print("Uploaded:", rp)

rt = ColabRuntime(s.url, s.token, kernel_id=s.kernel_id, session_id=s.session_id)
launch_code = """
import os, json, time, subprocess

subprocess.run(['apt-get', 'install', '-y', '-qq', 'ninja-build'], check=False)

# Reset status.json cleanly
p_st = '/content/nur_v01/status.json'
st = json.load(open(p_st))
st['stage'] = 'STAGE_2_VLLM_90GB_BOOT'
st['detail'] = 'Booting Full-Power 90GB VRAM Blackwell vLLM 0.24 cu128...'
st.pop('error', None)
json.dump(st, open(p_st, 'w'), indent=2)

# Top up Bucket B from 39,283 -> 60,500 on CPU in background
lf_b = open('/content/nur_v01/expand_b.log', 'a')
subprocess.Popen(['python3', '-u', '/content/expand_bucket_b_to_60k.py'], stdout=lf_b, stderr=subprocess.STDOUT, start_new_session=True)

# Launch Full-Power vLLM Master Daemon
lf = open('/content/nur_v01/pipeline.log', 'a')
p = subprocess.Popen(['python3', '-u', '/content/run_remote_master.py'], stdout=lf, stderr=subprocess.STDOUT, start_new_session=True)
open('/content/nur_v01/master.pid', 'w').write(str(p.pid))
print('Launched Full-Power Master PID:', p.pid, flush=True)

for i in range(18):
    time.sleep(5)
    gpu = subprocess.check_output(['nvidia-smi', '--query-gpu=utilization.gpu,memory.used,memory.total,power.draw', '--format=csv,noheader']).decode().strip()
    st = json.load(open(p_st))
    scnt = sum(1 for l in open('/content/nur_v01/data_buckets/vllm_synthesized_acd.jsonl', 'rb') if l.strip()) if os.path.exists('/content/nur_v01/data_buckets/vllm_synthesized_acd.jsonl') else 0
    print(f'[t={5*(i+1)}s] GPU=[{gpu}] | stage={st.get(\"stage\")} | disk_accepted={scnt}', flush=True)
    if scnt > 100 or st.get('stage') == 'FAILED':
        break
"""
for o in rt.execute_code(launch_code, timeout=140):
    if o.get("text"):
        print(o["text"].strip())
rt.stop()
