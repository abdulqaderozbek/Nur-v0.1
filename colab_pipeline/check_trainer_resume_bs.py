from colab_cli.common import state
from colab_cli.runtime import ColabRuntime

s = state.get_session("nur-v01")
rt = ColabRuntime(s.url, s.token, kernel_id=s.kernel_id, session_id=s.session_id)
code = """
import inspect
from transformers import Trainer
src = inspect.getsource(Trainer._inner_training_loop)
for i, line in enumerate(src.splitlines()):
    if "train_batch_size" in line or "resume_from_checkpoint" in line:
        print(f"{i}: {line}")
"""
try:
    for o in rt.execute_code(code, timeout=30):
        if o.get("text"):
            print(o["text"], end="")
finally:
    rt.stop()
