from colab_cli.common import state
from colab_cli.runtime import ColabRuntime

s = state.get_session("nur-v01")
rt = ColabRuntime(s.url, s.token, kernel_id=s.kernel_id, session_id=s.session_id)
code = """
import subprocess
print(subprocess.check_output(
    ["nvidia-smi", "--query-gpu=name,utilization.gpu,utilization.memory,memory.used,memory.total,power.draw,power.limit,clocks.sm,clocks.max.sm", "--format=csv"],
    text=True
))
"""
try:
    for o in rt.execute_code(code, timeout=30):
        if o.get("text"):
            print(o["text"], end="")
finally:
    rt.stop()
