from colab_cli.common import state
from colab_cli.runtime import ColabRuntime

s = state.get_session("nur-v01")
rt = ColabRuntime(s.url, s.token, kernel_id=s.kernel_id, session_id=s.session_id)
code = """
import subprocess, os
env = dict(os.environ, CUDA_VISIBLE_DEVICES="")
cmd = [
    "python3", "-c",
    "import torch, transformers, peft, datasets; "
    "print('VERSIONS:', torch.__version__, transformers.__version__, peft.__version__, datasets.__version__); "
    "from transformers import TrainingArguments; "
    "ta = TrainingArguments(output_dir='/tmp/t_check', num_train_epochs=1.5, per_device_train_batch_size=2, gradient_accumulation_steps=16, learning_rate=4e-5, lr_scheduler_type='cosine', warmup_ratio=0.04, bf16=False, optim='adamw_torch_fused', group_by_length=True, length_column_name='length', eval_strategy='steps', eval_steps=250, save_strategy='steps', save_steps=250, report_to='none'); "
    "print('TA_OK:', ta.num_train_epochs, ta.per_device_train_batch_size, ta.gradient_accumulation_steps)"
]
p = subprocess.run(cmd, env=env, capture_output=True, text=True)
print("RC:", p.returncode)
print("OUT:", p.stdout)
print("ERR:", p.stderr[-800:])
"""
try:
    for o in rt.execute_code(code, timeout=60):
        if o.get("text"):
            print(o["text"], end="")
finally:
    rt.stop()
