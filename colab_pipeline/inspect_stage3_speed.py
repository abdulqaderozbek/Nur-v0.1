from colab_cli.common import state
from colab_cli.runtime import ColabRuntime

s = state.get_session("nur-v01")
rt = ColabRuntime(s.url, s.token, kernel_id=s.kernel_id, session_id=s.session_id)
code = """
with open('/content/nur_v01/pipeline.log', 'r', encoding='utf-8', errors='replace') as f:
    lines = f.readlines()
print('=== PIPELINE LOG TAIL ===')
print(''.join(lines[-45:]))

from datasets import load_from_disk
ds = load_from_disk('/content/nur_v01/arrow_mmap_cache/train_mmap')
lens = ds['length']
print('N_TRAIN:', len(lens))
print('TOTAL_TOKENS_M:', round(sum(lens)/1e6, 2))
print('AVG_LEN:', round(sum(lens)/len(lens), 1), 'MAX_LEN:', max(lens), 'P50:', sorted(lens)[len(lens)//2], 'P90:', sorted(lens)[int(len(lens)*0.9)])
"""
try:
    for o in rt.execute_code(code, timeout=60):
        if o.get("text"):
            print(o["text"], end="")
finally:
    rt.stop()
