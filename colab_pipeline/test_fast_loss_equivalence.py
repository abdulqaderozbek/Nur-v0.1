from colab_cli.common import state
from colab_cli.runtime import ColabRuntime

s = state.get_session("nur-v01")
rt = ColabRuntime(s.url, s.token, kernel_id=s.kernel_id, session_id=s.session_id)
code = """
import subprocess, os
env = dict(os.environ, CUDA_VISIBLE_DEVICES="")
py = '''
import torch
import torch.nn.functional as F
from transformers import Qwen2Config, Qwen2ForCausalLM

torch.manual_seed(42)
cfg = Qwen2Config(vocab_size=1024, hidden_size=64, intermediate_size=128, num_hidden_layers=2, num_attention_heads=4, num_key_value_heads=2)
m1 = Qwen2ForCausalLM(cfg).to(torch.float32)
m2 = Qwen2ForCausalLM(cfg).to(torch.float32)
m2.load_state_dict(m1.state_dict())

# Batch of 2 right-padded sequences: seq0 len=5 (padded to 8), seq1 len=8
input_ids = torch.tensor([
    [10, 20, 30, 40, 2, 2, 2, 2],
    [11, 21, 31, 41, 51, 61, 71, 2],
], dtype=torch.long)
attn_mask = torch.tensor([
    [1, 1, 1, 1, 1, 0, 0, 0],
    [1, 1, 1, 1, 1, 1, 1, 1],
], dtype=torch.long)
labels = torch.tensor([
    [-100, -100, 30, 40, 2, -100, -100, -100],
    [-100, -100, -100, 41, 51, 61, 71, 2],
], dtype=torch.long)

# 1. Baseline HF forward (with 2D attn_mask and full [B, L, V] logits)
out1 = m1(input_ids=input_ids, attention_mask=attn_mask, labels=labels)
out1.loss.backward()

# 2. Fast FlashSDP forward: attention_mask=None (pure is_causal=True) + chunked active-only lm_head!
base_out = m2.model(input_ids=input_ids, attention_mask=None, use_cache=False)
hidden = base_out.last_hidden_state  # [B, L, H]
shift_hidden = hidden[:, :-1, :].reshape(-1, hidden.size(-1))
shift_labels = labels[:, 1:].reshape(-1)
active_idx = torch.nonzero(shift_labels != -100, as_tuple=False).squeeze(-1)
active_hidden = shift_hidden.index_select(0, active_idx)
active_targets = shift_labels.index_select(0, active_idx)

total_nll = None
chunk_sz = 3
for start in range(0, active_targets.numel(), chunk_sz):
    h_c = active_hidden[start:start+chunk_sz]
    t_c = active_targets[start:start+chunk_sz]
    logits_c = m2.lm_head(h_c).float()
    loss_c = F.cross_entropy(logits_c, t_c, reduction="sum")
    total_nll = loss_c if total_nll is None else (total_nll + loss_c)
loss2 = total_nll / active_targets.numel()
loss2.backward()

max_grad_diff = max((p1.grad - p2.grad).abs().max().item() for p1, p2 in zip(m1.parameters(), m2.parameters()))
print("LOSS1:", out1.loss.item(), "LOSS2:", loss2.item(), "ABS_DIFF:", abs(out1.loss.item() - loss2.item()))
print("MAX_GRAD_DIFF:", max_grad_diff)
assert abs(out1.loss.item() - loss2.item()) < 1e-6
assert max_grad_diff < 1e-5
print("EXACT_MATHEMATICAL_EQUIVALENCE_PROVEN!")
'''
p = subprocess.run(["python3", "-c", py], env=env, capture_output=True, text=True)
print("RC:", p.returncode)
print(p.stdout)
if p.returncode != 0:
    print(p.stderr)
"""
try:
    for o in rt.execute_code(code, timeout=60):
        if o.get("text"):
            print(o["text"], end="")
finally:
    rt.stop()
