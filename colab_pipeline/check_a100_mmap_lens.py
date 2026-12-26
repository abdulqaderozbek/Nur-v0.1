from colab_cli.common import state
from colab_cli.runtime import ColabRuntime

s = state.get_session("nur-v01")
rt = ColabRuntime(s.url, s.token, kernel_id=s.kernel_id, session_id=s.session_id)
code = """
from datasets import load_from_disk
ds = load_from_disk('/content/nur_v01/arrow_mmap_cache/train_mmap')
lens = sorted(ds['length'])
n = len(lens)
print('N:', n, 'TOTAL_M_TOK:', round(sum(lens)/1e6, 2))
print('P50:', lens[n//2], 'P90:', lens[int(n*0.9)], 'P95:', lens[int(n*0.95)], 'P99:', lens[int(n*0.99)], 'MAX:', lens[-1])
print('OVER_3200:', sum(1 for x in lens if x > 3200), 'OVER_4096:', sum(1 for x in lens if x > 4096))
"""
try:
    for o in rt.execute_code(code, timeout=30):
        if o.get("text"):
            print(o["text"], end="")
finally:
    rt.stop()
