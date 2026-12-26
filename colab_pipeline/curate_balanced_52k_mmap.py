from colab_cli.common import state
from colab_cli.runtime import ColabRuntime

s = state.get_session("nur-v01")
rt = ColabRuntime(s.url, s.token, kernel_id=s.kernel_id, session_id=s.session_id)
code = """
import os, json, shutil, collections
from datasets import load_from_disk
from transformers import AutoTokenizer

tok = AutoTokenizer.from_pretrained("deepseek-ai/DeepSeek-R1-Distill-Qwen-14B", trust_remote_code=True)
ds = load_from_disk("/content/nur_v01/arrow_mmap_cache/train_mmap")
lens = ds["length"]
print("Original train_mmap:", len(ds), "Total M tokens:", round(sum(lens)/1e6, 2))

# Match each row in train_mmap sequentially with train_55k.jsonl via decoded snippet of first 64 tokens
j = 0
n_ds = len(ds)
row_meta = []  # (idx_in_ds, bucket, lang, length)

# Fast exact prefix-token match: encode just the first 120 chars of user message or match sequentially
# Remember build_disk_mmap_dataset yielded rows in strict sequential order of train_55k.jsonl whenever encode_r1_example != None!
# Let's verify using a fast subsequence check on tokenizer.encode(user[:80])!
first_chunks = [set(ds[k]["input_ids"][:96]) for k in range(n_ds)]

with open("/content/nur_v01/train_55k.jsonl", encoding="utf-8") as f:
    for line in f:
        if not line.strip() or j >= n_ds:
            continue
        r = json.loads(line)
        msgs = r["messages"]
        u_first = next((m["content"] for m in msgs if m["role"] == "user"), "")[:80]
        probe_ids = tok.encode(u_first, add_special_tokens=False)[:12]
        if probe_ids and sum(1 for t in probe_ids if t in first_chunks[j]) >= max(1, int(len(probe_ids)*0.75)):
            row_meta.append((j, r.get("bucket", "unknown"), r.get("lang", "multi"), lens[j]))
            j += 1

print("Matched sequential rows:", j, "of", n_ds)
assert j == n_ds, f"Expected full match {n_ds}, got {j}"

keep_indices = []
kept_buckets = collections.Counter()
kept_langs = collections.Counter()
kept_tokens = 0

# Keep 100% of ALL domain buckets (A_security_vuln_patch, A_senior_5langs_sec, C1, C2, D_nur_v01_identity) up to full 8192!
# For B_senior_code_math (OpenThoughts 671B R1), keep all non-cpp <= 3600 tokens + concise cpp <= 3150 tokens (~28,200 crisp R1 traces)
for idx_ds, b, lg, l_tok in row_meta:
    keep = False
    if b != "B_senior_code_math":
        keep = True
    else:
        if lg in ("go", "c", "rust", "python", "sec_math") and l_tok <= 3500:
            keep = True
        elif l_tok <= 2950:
            keep = True
    if keep:
        keep_indices.append(idx_ds)
        kept_buckets[b] += 1
        kept_langs[lg] += 1
        kept_tokens += l_tok

keep_indices.sort()
print("Curated balanced <think> count:", len(keep_indices))
print("Curated total M tokens:", round(kept_tokens / 1e6, 2), "(1.5 epochs =", round(kept_tokens * 1.5 / 1e6, 2), "M tokens)")
print("Curated buckets:", dict(kept_buckets))
print("Curated langs:", dict(kept_langs))

out_tmp = "/content/nur_v01/arrow_mmap_cache/train_mmap_balanced"
if os.path.exists(out_tmp):
    shutil.rmtree(out_tmp)
ds_bal = ds.select(keep_indices)
ds_bal.save_to_disk(out_tmp)
print("Saved train_mmap_balanced:", len(ds_bal))
"""
try:
    for o in rt.execute_code(code, timeout=120):
        if o.get("text"):
            print(o["text"], end="")
finally:
    rt.stop()
