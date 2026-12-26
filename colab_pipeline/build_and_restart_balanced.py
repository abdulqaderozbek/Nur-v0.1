import py_compile
from colab_cli.common import state
from colab_cli.contents import ContentsClient
from colab_cli.runtime import ColabRuntime

py_compile.compile(r"c:\Users\Kadir\Desktop\ai\colab_pipeline\03_train_bf16_h100.py", doraise=True)

s = state.get_session("nur-v01")
cc = ContentsClient(s)
cc.upload(r"c:\Users\Kadir\Desktop\ai\colab_pipeline\03_train_bf16_h100.py", "content/03_train_bf16_h100.py")

rt = ColabRuntime(s.url, s.token, kernel_id=s.kernel_id, session_id=s.session_id)
code = """
import os, time, shutil, subprocess
from datasets import load_from_disk
from transformers import AutoTokenizer

tok = AutoTokenizer.from_pretrained("deepseek-ai/DeepSeek-R1-Distill-Qwen-14B", trust_remote_code=True, local_files_only=True)
user_tid = tok.encode("<｜User｜>", add_special_tokens=False)[0]
ds = load_from_disk("/content/nur_v01/arrow_mmap_cache/train_mmap")
lens = ds["length"]

keep_indices = []
domain_sys_cnt = 0
concise_nosys_cnt = 0
kept_toks = 0

# Fast batch column access via PyArrow slice of first 2 tokens only!
import pyarrow.compute as pc
tbl = ds.data.table
first2 = pc.list_slice(tbl["input_ids"], 0, 2).to_pylist()

for i, (pair, l_tok) in enumerate(zip(first2, lens)):
    has_sys = (len(pair) >= 2 and pair[1] != user_tid)
    if has_sys:
        keep_indices.append(i)
        domain_sys_cnt += 1
        kept_toks += l_tok
    elif l_tok <= 3100:
        keep_indices.append(i)
        concise_nosys_cnt += 1
        kept_toks += l_tok

print(f"CURATED: total={len(keep_indices)} (domain_with_sys_full8k={domain_sys_cnt}, concise_nosys_id_and_r1={concise_nosys_cnt})")
print(f"TOKENS: {kept_toks/1e6:.2f}M (1.5 epochs = {kept_toks*1.5/1e6:.2f}M, down from {sum(lens)*1.5/1e6:.2f}M!)")

out_bal = "/content/nur_v01/arrow_mmap_cache/train_mmap_balanced"
if os.path.exists(out_bal):
    shutil.rmtree(out_bal)
ds_bal = ds.select(keep_indices)
ds_bal.save_to_disk(out_bal)
print("SAVED train_mmap_balanced:", len(ds_bal))

# Restart master cleanly with train_mmap_balanced + 36/48 selective checkpointing + FastFlash
subprocess.run(["pkill", "-TERM", "-f", "run_remote_master.py"], check=False)
subprocess.run(["pkill", "-TERM", "-f", "03_train_bf16_h100.py"], check=False)
time.sleep(2)
subprocess.run(["pkill", "-9", "-f", "03_train_bf16_h100.py"], check=False)
time.sleep(1)

launcher = (
    "import subprocess; "
    "lf = open('/content/nur_v01/pipeline.log', 'a'); "
    "p = subprocess.Popen(['python3', '-u', '/content/run_remote_master.py'], stdout=lf, stderr=subprocess.STDOUT, start_new_session=True); "
    "open('/content/nur_v01/master.pid', 'w').write(str(p.pid))"
)
subprocess.run(["python3", "-c", launcher], check=True)
print("NEW_BALANCED_MASTER_PID:", open("/content/nur_v01/master.pid").read().strip())
"""
try:
    for o in rt.execute_code(code, timeout=90):
        if o.get("text"):
            print(o["text"], end="")
finally:
    rt.stop()
