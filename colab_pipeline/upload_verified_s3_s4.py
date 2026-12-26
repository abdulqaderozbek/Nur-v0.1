import py_compile
from colab_cli.common import state
from colab_cli.contents import ContentsClient
from colab_cli.runtime import ColabRuntime

for p in [
    r"c:\Users\Kadir\Desktop\ai\colab_pipeline\03_train_bf16_h100.py",
    r"c:\Users\Kadir\Desktop\ai\colab_pipeline\04_merge_and_quantize_gguf.py",
]:
    py_compile.compile(p, doraise=True)

s = state.get_session("nur-v01")
cc = ContentsClient(s)
cc.upload(r"c:\Users\Kadir\Desktop\ai\colab_pipeline\03_train_bf16_h100.py", "content/03_train_bf16_h100.py")
cc.upload(r"c:\Users\Kadir\Desktop\ai\colab_pipeline\04_merge_and_quantize_gguf.py", "content/04_merge_and_quantize_gguf.py")

rt = ColabRuntime(s.url, s.token, kernel_id=s.kernel_id, session_id=s.session_id)
try:
    outs = rt.execute_code(
        "import subprocess\n"
        "subprocess.run(['python3', '-m', 'py_compile', '/content/03_train_bf16_h100.py', '/content/04_merge_and_quantize_gguf.py'], check=True)\n"
        "with open('/content/03_train_bf16_h100.py') as f: txt = f.read()\n"
        "assert 'warmup_steps=' in txt and 'warmup_ratio' not in txt and 'group_by_length' not in txt and 'num_train_epochs=1.5' in txt and 'r=64' in txt\n"
        "print('REMOTE_UPLOAD_AND_VERIFY_OK')\n",
        timeout=60,
    )
    for o in outs:
        if o.get("text"):
            print(o["text"], end="")
finally:
    rt.stop()
