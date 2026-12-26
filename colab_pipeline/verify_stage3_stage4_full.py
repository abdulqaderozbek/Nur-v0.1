from colab_cli.common import state
from colab_cli.runtime import ColabRuntime

s = state.get_session("nur-v01")
rt = ColabRuntime(s.url, s.token, kernel_id=s.kernel_id, session_id=s.session_id)
code = """
import subprocess, os
env = dict(os.environ, CUDA_VISIBLE_DEVICES="")
test_py = '''
import os, inspect, tempfile, shutil, subprocess, sys
import torch, transformers, peft, datasets
from datasets import Dataset, load_from_disk
from transformers import AutoTokenizer, AutoModelForCausalLM, Qwen2Config, Qwen2ForCausalLM, TrainingArguments, Trainer
from peft import LoraConfig, get_peft_model, PeftModel

tmp = tempfile.mkdtemp(prefix="dryrun_s34_")
try:
    tok = AutoTokenizer.from_pretrained("deepseek-ai/DeepSeek-R1-Distill-Qwen-14B", trust_remote_code=True)
    def gen():
        for i in range(8):
            ids = [tok.bos_token_id or 151646, 100+i, 200+i, 151648, 300+i, 151649, 400+i, tok.eos_token_id]
            yield {"input_ids": ids, "labels": [-100, -100, -100, 151648, 300+i, 151649, 400+i, tok.eos_token_id], "length": len(ids)}
    ds = Dataset.from_generator(gen, cache_dir=tmp+"/cache", writer_batch_size=4)
    ds.save_to_disk(tmp+"/ds")
    ds2 = load_from_disk(tmp+"/ds")
    print("DATASET_OK:", len(ds2))

    cfg = Qwen2Config(vocab_size=152064, hidden_size=64, intermediate_size=128, num_hidden_layers=2, num_attention_heads=4, num_key_value_heads=2)
    m_init = Qwen2ForCausalLM(cfg)
    m_init.save_pretrained(tmp+"/base_tiny")
    tok.save_pretrained(tmp+"/base_tiny")

    m = AutoModelForCausalLM.from_pretrained(tmp+"/base_tiny", dtype=torch.bfloat16, low_cpu_mem_usage=True)
    m.config.use_cache = False
    m.enable_input_require_grads()
    lcfg = LoraConfig(r=8, lora_alpha=16, lora_dropout=0.0, bias="none", task_type="CAUSAL_LM",
                      target_modules=["q_proj", "k_proj", "v_proj", "o_proj", "gate_proj", "up_proj", "down_proj"])
    pm = get_peft_model(m, lcfg)

    ta = TrainingArguments(
        output_dir=tmp+"/ckpt",
        num_train_epochs=1.5,
        max_steps=2,
        per_device_train_batch_size=2,
        per_device_eval_batch_size=2,
        gradient_accumulation_steps=2,
        learning_rate=4e-5,
        lr_scheduler_type="cosine",
        warmup_steps=1,
        weight_decay=0.01,
        max_grad_norm=1.0,
        bf16=False,
        use_cpu=True,
        gradient_checkpointing=True,
        gradient_checkpointing_kwargs={"use_reentrant": False},
        optim="adamw_torch",
        logging_steps=1,
        eval_strategy="no",
        save_strategy="no",
        dataloader_num_workers=0,
        remove_unused_columns=False,
        report_to="none",
        seed=2026,
    )
    def coll(feats):
        return {
            "input_ids": torch.tensor([f["input_ids"] for f in feats], dtype=torch.long),
            "attention_mask": torch.ones((len(feats), len(feats[0]["input_ids"])), dtype=torch.long),
            "labels": torch.tensor([f["labels"] for f in feats], dtype=torch.long),
        }
    tr = Trainer(model=pm, args=ta, train_dataset=ds2, data_collator=coll)
    res = tr.train()
    print("TRAIN_DRYRUN_OK:", res.training_loss)

    pm.save_pretrained(tmp+"/adapter")
    tok.save_pretrained(tmp+"/adapter")
    base2 = AutoModelForCausalLM.from_pretrained(tmp+"/base_tiny", dtype=torch.bfloat16, low_cpu_mem_usage=True)
    pm2 = PeftModel.from_pretrained(base2, tmp+"/adapter")
    merged = pm2.merge_and_unload()
    merged.save_pretrained(tmp+"/merged", safe_serialization=True, max_shard_size="4GB")
    tok.save_pretrained(tmp+"/merged")
    print("MERGE_DRYRUN_OK")

    subprocess.run([sys.executable, "/content/llama.cpp/convert_hf_to_gguf.py", tmp+"/merged", "--outfile", tmp+"/tiny.gguf", "--outtype", "f16"], check=True)
    print("CONVERT_GGUF_DRYRUN_OK:", os.path.getsize(tmp+"/tiny.gguf"))
finally:
    shutil.rmtree(tmp, ignore_errors=True)
'''
p = subprocess.run(["python3", "-c", test_py], env=env, capture_output=True, text=True)
print("DRYRUN_RC:", p.returncode)
print(p.stdout)
if p.returncode != 0:
    print("ERR:", p.stderr[-1800:])
"""
try:
    for o in rt.execute_code(code, timeout=120):
        if o.get("text"):
            print(o["text"], end="")
finally:
    rt.stop()
