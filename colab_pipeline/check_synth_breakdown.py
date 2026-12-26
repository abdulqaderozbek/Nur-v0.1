import json, collections

bc = collections.Counter()
lc = collections.Counter()
sc = collections.Counter()
n = 0
with open("/content/nur_v01/data_buckets/vllm_synthesized_acd.jsonl", encoding="utf-8") as f:
    for line in f:
        if not line.strip():
            continue
        n += 1
        r = json.loads(line)
        bc[r.get("bucket")] += 1
        lc[r.get("lang")] += 1
        sc[r.get("source")] += 1

print("TOTAL_SYNTH_NOW:", n)
print("BUCKETS:", dict(bc))
print("LANGS:", dict(lc))
print("SOURCES:", dict(sc))
