#!/usr/bin/env python3
"""
Pure-CPU Zero-RAM Background Expander for Bucket B (`27,000 -> 60,500` 671B R1 <think> traces)
So total dataset = `60,500` (671B R1 Senior Rust/Go/C++/C/Python/Systems/Math) + `29,500` (vLLM CVE/CWE/Patch/Identity) = `90,000` samples!
Writes atomically via temporary file + append before vLLM finishes (~6 min on 48-core AMD Turin vs ~70 min vLLM run).
"""
import os
import gc
import json
import random
import hashlib
from datasets import load_dataset

os.environ["TOKENIZERS_PARALLELISM"] = "false"

BUCKET_B_PATH = "/content/nur_v01/data_buckets/bucket_b_671b_r1.jsonl"
EXTRA_TMP_PATH = "/content/nur_v01/data_buckets/bucket_b_extra_33k5.jsonl"
TARGET_TOTAL_B = 60500

NUR_SYS_EN = [
    "You are Nur (version 0.1 / Nur v0.1), a senior cybersecurity, vulnerability research, exploit mechanics analysis, reverse engineering, and systems software engineering AI model specializing in Python, Go, C++, C, and Rust.",
    "",
]


def detect_lang(text: str):
    tl = text.lower()
    if any(k in text for k in ["fn main(", "impl ", "unsafe {", "&mut ", "Result<", "tokio::", "```rust"]):
        return "rust"
    if any(k in text for k in ["package main", "func ", "go func(", "chan ", "err != nil", "http.Handler", "```go"]):
        return "go"
    if any(k in text for k in ["#include <iostream>", "#include <vector>", "std::", "unique_ptr", "template<", "```cpp", "```c++"]):
        return "cpp"
    if any(k in text for k in ["#include <stdio.h>", "#include <stdint.h>", "malloc(", "uint32_t", "uint8_t", "sizeof(", "```c\n"]):
        return "c"
    if any(k in text for k in ["def ", "async def ", "import asyncio", "import struct", "```python"]):
        return "python"
    if any(k in tl for k in ["cwe-", "cve-", "overflow", "injection", "cipher", "xor", "modulo", "2^32", "bitmask", "graph", "tree", "dynamic programming"]):
        return "sec_math"
    return None


def norm_think(text: str):
    if not text or not isinstance(text, str):
        return None
    t = text.strip()
    if "<|begin_of_thought|>" in t and "<|end_of_thought|>" in t:
        p = t.split("<|begin_of_thought|>", 1)[1].split("<|end_of_thought|>", 1)
        r = p[0].strip()
        s = p[1].replace("<|begin_of_solution|>", "").replace("<|end_of_solution|>", "").strip()
        return (r, s) if (len(r) >= 120 and len(s) >= 40) else None
    if "<think>" in t and "</think>" in t:
        a = t.split("<think>", 1)[1]
        if "</think>" not in a:
            return None
        r, s = a.split("</think>", 1)
        r, s = r.strip(), s.strip()
        if "<think>" in s or "</think>" in s:
            return None
        return (r, s) if (len(r) >= 120 and len(s) >= 40) else None
    return None


def main():
    seen = set()
    existing = 0
    if os.path.exists(BUCKET_B_PATH):
        with open(BUCKET_B_PATH, "r", encoding="utf-8") as f:
            for line in f:
                if not line.strip():
                    continue
                existing += 1
                row = json.loads(line)
                u = row["messages"][-2]["content"]
                seen.add(hashlib.sha1(u.encode("utf-8")).digest())
    if existing >= TARGET_TOTAL_B:
        print(f"[EXPAND-B] Already at {existing} rows >= {TARGET_TOTAL_B}. Done!", flush=True)
        return

    needed = TARGET_TOTAL_B - existing
    print(f"[EXPAND-B] Existing={existing}; streaming +{needed} unique 671B R1 <think> code/systems/math traces...", flush=True)
    rng = random.Random(202664)
    added = 0

    with open(EXTRA_TMP_PATH, "w", encoding="utf-8") as out_f:
        def try_add(u_txt: str, a_txt: str, src_name: str):
            nonlocal added
            if not u_txt or not a_txt:
                return
            h = hashlib.sha1(u_txt.encode("utf-8")).digest()
            if h in seen:
                return
            parsed = norm_think(a_txt)
            if not parsed:
                return
            r, s = parsed
            clean_a = f"<think>\n{r}\n</think>\n\n{s}"
            if len(u_txt) + len(clean_a) > 25000:
                return
            lg = detect_lang(u_txt + "\n" + s[-3500:]) or "cpp"
            sys_p = rng.choice(NUR_SYS_EN)
            msgs = ([{"role": "system", "content": sys_p}] if sys_p else []) + [
                {"role": "user", "content": u_txt},
                {"role": "assistant", "content": clean_a},
            ]
            seen.add(h)
            out_f.write(json.dumps({"messages": msgs, "bucket": "B_senior_code_math", "lang": lg, "source": src_name}, ensure_ascii=False) + "\n")
            added += 1
            if added % 500 == 0:
                out_f.flush()
            if added % 5000 == 0:
                gc.collect()
                print(f"[EXPAND-B] +{added}/{needed} unique 671B <think> rows streamed...", flush=True)

        # 1. Bespoke-Stratos-17k (high-signal 671B R1 code + math traces)
        try:
            for row in load_dataset("bespokelabs/Bespoke-Stratos-17k", split="train", streaming=True):
                if added >= needed:
                    break
                convs = row.get("conversations") or []
                if len(convs) >= 2:
                    try_add(convs[0].get("value", ""), convs[1].get("value", ""), "Bespoke-Stratos-17k")
        except Exception as e:
            print(f"[EXPAND-B WARN] Bespoke-Stratos: {e}", flush=True)

        # 2. Deep scan of OpenThoughts3-1.2M code-first rows
        try:
            for row in load_dataset("open-thoughts/OpenThoughts3-1.2M", split="train", streaming=True):
                if added >= needed:
                    break
                dom = str(row.get("domain") or "").lower()
                if dom != "code":
                    continue
                convs = row.get("conversations") or []
                if len(convs) >= 2:
                    try_add(convs[0].get("value", ""), convs[1].get("value", ""), "OpenThoughts3-code")
        except Exception as e:
            print(f"[EXPAND-B WARN] OpenThoughts3-code: {e}", flush=True)

        # 3. Top up from OpenThoughts-114k metadata (114,000 671B R1 reasoning+solution rows!)
        if added < needed:
            try:
                for row in load_dataset("open-thoughts/OpenThoughts-114k", "metadata", split="train", streaming=True):
                    if added >= needed:
                        break
                    prob = row.get("problem") or ""
                    reas = row.get("deepseek_reasoning") or ""
                    sol = row.get("deepseek_solution") or ""
                    if prob and reas and sol:
                        try_add(prob, f"<think>\n{reas.strip()}\n</think>\n\n{sol.strip()}", "OpenThoughts-114k")
            except Exception as e:
                print(f"[EXPAND-B WARN] OpenThoughts-114k: {e}", flush=True)

        # 4. Top up any remainder from open-r1/codeforces-cots
        if added < needed:
            try:
                for row in load_dataset("open-r1/codeforces-cots", "solutions_decontaminated", split="train", streaming=True):
                    if added >= needed:
                        break
                    msgs = row.get("messages") or []
                    if len(msgs) >= 2:
                        try_add(msgs[0].get("content", ""), msgs[-1].get("content", ""), "codeforces-cots")
            except Exception as e:
                print(f"[EXPAND-B WARN] codeforces-cots: {e}", flush=True)

        out_f.flush()

    # Append atomically line-by-line onto BUCKET_B_PATH
    with open(EXTRA_TMP_PATH, "rb") as src, open(BUCKET_B_PATH, "ab") as dst:
        while True:
            blk = src.read(4 * 1024 * 1024)
            if not blk:
                break
            dst.write(blk)
        dst.flush()
    os.remove(EXTRA_TMP_PATH)
    print(f"[EXPAND-B] COMPLETE! Bucket B expanded to {existing + added} rows (-> ~90,000 total dataset!).", flush=True)


if __name__ == "__main__":
    main()
