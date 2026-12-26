import py_compile
from colab_cli.common import state
from colab_cli.contents import ContentsClient
from colab_cli.runtime import ColabRuntime

for lp in [
    r"c:\Users\Kadir\Desktop\ai\colab_pipeline\02_build_55k_r1_dataset.py",
    r"c:\Users\Kadir\Desktop\ai\colab_pipeline\run_remote_master.py",
]:
    py_compile.compile(lp, doraise=True)
print("Local py_compile OK!")

s = state.get_session("nur-v01")
cc = ContentsClient(s)
cc.upload(r"c:\Users\Kadir\Desktop\ai\colab_pipeline\02_build_55k_r1_dataset.py", "content/02_build_55k_r1_dataset.py")
cc.upload(r"c:\Users\Kadir\Desktop\ai\colab_pipeline\run_remote_master.py", "content/run_remote_master.py")
print("Uploaded native cu130 Blackwell SDPA 02_build_55k_r1_dataset.py & run_remote_master.py!")

rt = ColabRuntime(s.url, s.token, kernel_id=s.kernel_id, session_id=s.session_id)
reset_code = """
import json
p = '/content/nur_v01/status.json'
d = json.load(open(p))
d['stage'] = 'STAGE_2_BLACKWELL_RESUMING'
d['detail'] = 'Starting Native Blackwell cu130 BF16 SDPA Batched Engine (~2500 tok/s)...'
d.pop('error', None)
json.dump(d, open(p, 'w'), indent=2)
print('expand_b tail:', open('/content/nur_v01/expand_b.log').read()[-350:].strip())
"""
for o in rt.execute_code(reset_code, timeout=30):
    if o.get("text"):
        print(o["text"].strip())
rt.stop()
