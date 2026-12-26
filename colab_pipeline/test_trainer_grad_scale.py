from colab_cli.common import state
from colab_cli.runtime import ColabRuntime

s = state.get_session("nur-v01")
rt = ColabRuntime(s.url, s.token, kernel_id=s.kernel_id, session_id=s.session_id)
code = """
import subprocess, os
env = dict(os.environ, CUDA_VISIBLE_DEVICES="")
py = '''
import tempfile, shutil
import torch
import torch.nn.functional as F
from torch.utils.data import Sampler
from datasets import Dataset
from transformers import Qwen2Config, Qwen2ForCausalLM, TrainingArguments, Trainer
from peft import LoraConfig, get_peft_model

class FastFlashTrainer(Trainer):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        # Let Trainer divide loss by gradient_accumulation_steps itself cleanly
        self.model_accepts_loss_kwargs = False

    def compute_loss(self, model, inputs, return_outputs=False, num_items_in_batch=None):
        input_ids = inputs["input_ids"]
        labels = inputs["labels"]
        # PeftModel wraps Qwen2ForCausalLM at model.base_model.model
        causal_lm = model.base_model.model if hasattr(model, "base_model") and hasattr(model.base_model, "model") else model
        backbone = causal_lm.model
        lm_head = causal_lm.lm_head

        out = backbone(input_ids=input_ids, attention_mask=None, use_cache=False)
        hidden = out.last_hidden_state
        shift_hidden = hidden[:, :-1, :].reshape(-1, hidden.size(-1))
        shift_labels = labels[:, 1:].reshape(-1)
        active_idx = torch.nonzero(shift_labels != -100, as_tuple=False).squeeze(-1)
        if active_idx.numel() == 0:
            loss = hidden.sum() * 0.0
            return (loss, out) if return_outputs else loss

        active_hidden = shift_hidden.index_select(0, active_idx)
        active_targets = shift_labels.index_select(0, active_idx)
        total_nll = None
        chunk_sz = 2048
        for start in range(0, active_targets.numel(), chunk_sz):
            logits_c = lm_head(active_hidden[start:start + chunk_sz]).float()
            loss_c = F.cross_entropy(logits_c, active_targets[start:start + chunk_sz], reduction="sum")
            total_nll = loss_c if total_nll is None else (total_nll + loss_c)

        loss = total_nll / active_targets.numel()
        return (loss, out) if return_outputs else loss

tmp = tempfile.mkdtemp()
try:
    torch.manual_seed(7)
    cfg = Qwen2Config(vocab_size=512, hidden_size=32, intermediate_size=64, num_hidden_layers=2, num_attention_heads=4, num_key_value_heads=2)
    b1 = Qwen2ForCausalLM(cfg)
    b2 = Qwen2ForCausalLM(cfg)
    b2.load_state_dict(b1.state_dict())
    lcfg = LoraConfig(r=4, lora_alpha=8, target_modules=["q_proj", "v_proj"], task_type="CAUSAL_LM")
    torch.manual_seed(99)
    p1 = get_peft_model(b1, lcfg)
    torch.manual_seed(99)
    p2 = get_peft_model(b2, lcfg)

    rows = [
        {"input_ids": [1, 10, 20, 30, 2, 2], "attention_mask": [1, 1, 1, 1, 1, 0], "labels": [-100, -100, 20, 30, 2, -100], "length": 5},
        {"input_ids": [1, 11, 21, 31, 41, 2], "attention_mask": [1, 1, 1, 1, 1, 1], "labels": [-100, -100, 21, 31, 41, 2], "length": 6},
        {"input_ids": [1, 12, 22, 2, 2, 2], "attention_mask": [1, 1, 1, 1, 0, 0], "labels": [-100, -100, 22, 2, -100, -100], "length": 4},
        {"input_ids": [1, 13, 23, 33, 2, 2], "attention_mask": [1, 1, 1, 1, 1, 0], "labels": [-100, -100, 23, 33, 2, -100], "length": 5},
    ]
    ds = Dataset.from_list(rows)
    def coll(fs):
        return {k: torch.tensor([f[k] for f in fs], dtype=torch.long) for k in ["input_ids", "attention_mask", "labels"]}
    ta1 = TrainingArguments(output_dir=tmp+"/c1", max_steps=1, per_device_train_batch_size=2, gradient_accumulation_steps=1, learning_rate=1e-3, use_cpu=True, report_to="none", seed=123, remove_unused_columns=False)
    ta2 = TrainingArguments(output_dir=tmp+"/c2", max_steps=1, per_device_train_batch_size=2, gradient_accumulation_steps=1, learning_rate=1e-3, use_cpu=True, report_to="none", seed=123, remove_unused_columns=False)
    t1 = Trainer(model=p1, args=ta1, train_dataset=ds, eval_dataset=ds, data_collator=coll)
    t2 = FastFlashTrainer(model=p2, args=ta2, train_dataset=ds, eval_dataset=ds, data_collator=coll)
    r1 = t1.train()
    r2 = t2.train()
    e1 = t1.evaluate()
    e2 = t2.evaluate()
    wdiff = max((w1 - w2).abs().max().item() for (_, w1), (_, w2) in zip(p1.named_parameters(), p2.named_parameters()))
    print("TRAIN_LOSS_1:", r1.training_loss, "TRAIN_LOSS_2:", r2.training_loss)
    print("EVAL_LOSS_1:", e1["eval_loss"], "EVAL_LOSS_2:", e2["eval_loss"])
    print("UPDATED_WEIGHT_MAX_DIFF:", wdiff)
    assert abs(r1.training_loss - r2.training_loss) < 1e-5
    assert abs(e1["eval_loss"] - e2["eval_loss"]) < 1e-5
    assert wdiff < 1e-6
    print("TRAINER_TRAIN_AND_EVAL_EQUIVALENCE_100_PERCENT!")
finally:
    shutil.rmtree(tmp, ignore_errors=True)
'''
p = subprocess.run(["python3", "-c", py], env=env, capture_output=True, text=True)
print("RC:", p.returncode)
print(p.stdout)
if p.returncode != 0:
    print(p.stderr[-1500:])
"""
try:
    for o in rt.execute_code(code, timeout=60):
        if o.get("text"):
            print(o["text"], end="")
finally:
    rt.stop()
