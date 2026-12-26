from colab_cli.common import state
from colab_cli.runtime import ColabRuntime

s = state.get_session("nur-v01")
rt = ColabRuntime(s.url, s.token, kernel_id=s.kernel_id, session_id=s.session_id)
code = """
import inspect
from transformers.models.qwen2.modeling_qwen2 import Qwen2DecoderLayer
print("MRO:", [c.__name__ for c in Qwen2DecoderLayer.__mro__])
for base in Qwen2DecoderLayer.__mro__:
    if "Checkpoint" in base.__name__:
        print(inspect.getsource(base))
"""
try:
    for o in rt.execute_code(code, timeout=30):
        if o.get("text"):
            print(o["text"], end="")
finally:
    rt.stop()
