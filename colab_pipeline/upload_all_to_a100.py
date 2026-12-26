import os
import py_compile
from colab_cli.common import state
from colab_cli.contents import ContentsClient

PIPELINE_DIR = r"c:\Users\Kadir\Desktop\ai\colab_pipeline"
FILES = [
    "local_raw_security.tar.gz",
    "00_setup_h100_env.py",
    "02_build_55k_r1_dataset.py",
    "03_train_bf16_h100.py",
    "04_merge_and_quantize_gguf.py",
    "append_identity_and_multiturn_boost.py",
    "run_remote_master.py",
]

for fn in FILES:
    p = os.path.join(PIPELINE_DIR, fn)
    if fn.endswith(".py"):
        py_compile.compile(p, doraise=True)

s = state.get_session("nur-v01")
cc = ContentsClient(s)
for fn in FILES:
    p = os.path.join(PIPELINE_DIR, fn)
    cc.upload(p, f"content/{fn}")
    print(f"UPLOADED_OK: {fn} ({os.path.getsize(p)/1024:.1f} KB)")
