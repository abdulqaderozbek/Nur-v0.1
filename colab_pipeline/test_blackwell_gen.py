import subprocess, time, torch
from transformers import AutoTokenizer, AutoModelForCausalLM

torch.backends.cuda.matmul.allow_tf32 = True
torch.backends.cuda.enable_flash_sdp(True)

tok = AutoTokenizer.from_pretrained("deepseek-ai/DeepSeek-R1-Distill-Qwen-14B")
tok.padding_side = "left"
if tok.pad_token_id is None:
    tok.pad_token = tok.eos_token

t_load = time.time()
m = AutoModelForCausalLM.from_pretrained(
    "deepseek-ai/DeepSeek-R1-Distill-Qwen-14B",
    torch_dtype=torch.bfloat16,
    low_cpu_mem_usage=True,
    attn_implementation="sdpa",
    device_map={"": 0},
)
m.eval()
print("Model loaded in", round(time.time() - t_load, 2), "s")

bs = 96
inp = tok(["<｜begin▁of▁sentence｜><｜User｜>Rust unsafe slice overflow CWE nedir?<｜Assistant｜><think>\n"] * bs, return_tensors="pt", padding=True).to("cuda")
# Warmup 4 tokens
with torch.no_grad():
    _ = m.generate(**inp, max_new_tokens=4, do_sample=False, pad_token_id=tok.eos_token_id)
torch.cuda.synchronize()

t0 = time.time()
with torch.no_grad():
    out = m.generate(**inp, max_new_tokens=64, do_sample=True, temperature=0.55, top_p=0.95, pad_token_id=tok.eos_token_id)
torch.cuda.synchronize()
dt = time.time() - t0
total_toks = bs * 64
print(f"BATCH={bs} x 64 = {total_toks} tokens in {dt:.2f}s => {total_toks/dt:.1f} tok/s | VRAM={torch.cuda.max_memory_allocated()/1e9:.1f} GB")
