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
import subprocess, time, os

# 1. Compile & dry-test MicrobatchShuffledLengthSampler in 03_train_bf16_h100.py
subprocess.run(["python3", "-m", "py_compile", "/content/03_train_bf16_h100.py"], check=True)
subprocess.run([
    "python3", "-c",
    "import importlib.util; spec = importlib.util.spec_from_file_location('s3', '/content/03_train_bf16_h100.py'); "
    "m = importlib.util.module_from_spec(spec); spec.loader.exec_module(m); "
    "smp = m.MicrobatchShuffledLengthSampler([100 + (i % 50)*80 for i in range(1003)], micro_batch_size=4, megabatch_mult=32); "
    "idxs = list(smp); assert len(idxs) == 1003 and sorted(idxs) == list(range(1003)); print('SAMPLER_BIJECTION_OK')"
], env=dict(os.environ, CUDA_VISIBLE_DEVICES=""), check=True)

# 2. Gracefully stop slow Step-7 03_train_bf16_h100.py & old master, then relaunch master (which skips Stage 2 & loads Arrow mmap in 0.2s!)
subprocess.run(["pkill", "-TERM", "-f", "run_remote_master.py"], check=False)
subprocess.run(["pkill", "-TERM", "-f", "03_train_bf16_h100.py"], check=False)
time.sleep(2)
subprocess.run(["pkill", "-9", "-f", "03_train_bf16_h100.py"], check=False)
time.sleep(1)

launcher = (
    "import subprocess, json; "
    "open('/content/nur_v01/status.json', 'w').write(json.dumps({'stage': 'RESTARTING_FAST_32_48', 'completed': False})); "
    "lf = open('/content/nur_v01/pipeline.log', 'a'); "
    "p = subprocess.Popen(['python3', '-u', '/content/run_remote_master.py'], stdout=lf, stderr=subprocess.STDOUT, start_new_session=True); "
    "open('/content/nur_v01/master.pid', 'w').write(str(p.pid))"
)
subprocess.run(["python3", "-c", launcher], check=True)
print("NEW_MASTER_PID:", open("/content/nur_v01/master.pid").read().strip())
"""
try:
    for o in rt.execute_code(code, timeout=60):
        if o.get("text"):
            print(o["text"], end="")
finally:
    rt.stop()
