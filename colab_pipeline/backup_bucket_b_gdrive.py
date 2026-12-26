from colab_cli.common import state
from colab_cli.runtime import ColabRuntime

s = state.get_session("nur-v01")
rt = ColabRuntime(s.url, s.token, kernel_id=s.kernel_id, session_id=s.session_id)
code = """
import os, shutil
src = "/content/nur_v01/data_buckets/bucket_b_671b_r1.jsonl"
dst = "/content/drive/MyDrive/Nur_v0.1_Cloud_Backup/dataset_v01/bucket_b_671b_r1.jsonl"
os.makedirs(os.path.dirname(dst), exist_ok=True)
if os.path.exists(src) and not os.path.exists(dst):
    shutil.copy2(src, dst)
print("BUCKET_B_GDRIVE_SIZE_MB:", round(os.path.getsize(dst)/(1024**2), 1))
"""
try:
    for o in rt.execute_code(code, timeout=60):
        if o.get("text"):
            print(o["text"], end="")
finally:
    rt.stop()
