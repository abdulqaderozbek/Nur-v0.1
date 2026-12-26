r"""
============================================================
Nur-CyberSec v2 — %100 Gerçek Dünya QLoRA Eğitim Motoru
============================================================
Temel Model : unsloth/Qwen2.5-Coder-7B-Instruct-bnb-4bit
Veri Seti   : 9,664 Gerçek Dünya (MITRE CWE, ETH SVEN, CIRCL, OSV, OWASP, CISA) + Sarsılmaz Nur Kimliği
Kritik Fark : packing=False + train_on_responses_only -> Kusursuz <|im_end|> durma sinyali!

Kullanım:
  .\venv\Scripts\python.exe scripts\05_train_qlora.py
  .\venv\Scripts\python.exe scripts\05_train_qlora.py --max-steps 2   # Hızlı GPU doğrulama testi
============================================================
"""

import os
import sys
import gc
import time
import json
import shutil
import argparse
import yaml
from pathlib import Path
from datetime import datetime

os.environ["PYTORCH_CUDA_ALLOC_CONF"] = "expandable_segments:True"
os.environ["TOKENIZERS_PARALLELISM"] = "false"

# Unsloth MUST be imported before trl / transformers!
import unsloth
from unsloth import FastLanguageModel
from unsloth.chat_templates import train_on_responses_only
import torch
from transformers import TrainerCallback
from trl import SFTTrainer, SFTConfig
from datasets import load_dataset
from rich.console import Console
from rich.panel import Panel
from rich.table import Table

if sys.platform == "win32":
    try:
        sys.stdout.reconfigure(encoding="utf-8", line_buffering=True)
        sys.stderr.reconfigure(encoding="utf-8", line_buffering=True)
    except Exception:
        pass

console = Console(legacy_windows=False)

PROJECT_ROOT = Path(__file__).resolve().parent.parent
CONFIG_PATH = PROJECT_ROOT / "config" / "training_config.yaml"
PROCESSED_DIR = PROJECT_ROOT / "data" / "processed"


def load_config():
    if CONFIG_PATH.exists():
        with open(CONFIG_PATH, "r", encoding="utf-8") as f:
            return yaml.safe_load(f)
    return {}


class TimeoutAndProgressCallback(TrainerCallback):
    """Emniyet zaman kilidi ve düzenli ilerleme/ETA loglayıcı."""

    def __init__(self, max_hours=9.0):
        self.max_seconds = max_hours * 3600
        self.start_time = None

    def on_train_begin(self, args, state, control, **kwargs):
        self.start_time = time.time()
        console.print(
            f"[bold green]⏱️  Eğitim başladı | Toplam Adım: {state.max_steps} | "
            f"Emniyet Süresi: {self.max_seconds/3600:.1f} saat[/]"
        )

    def on_log(self, args, state, control, logs=None, **kwargs):
        if not logs or self.start_time is None or state.global_step == 0:
            return
        elapsed = time.time() - self.start_time
        sec_per_step = elapsed / max(state.global_step, 1)
        rem_steps = max(0, state.max_steps - state.global_step)
        eta_min = (rem_steps * sec_per_step) / 60.0
        if "loss" in logs:
            vram_gb = torch.cuda.memory_reserved(0) / (1024**3) if torch.cuda.is_available() else 0.0
            print(
                f"[Adım {state.global_step}/{state.max_steps}] "
                f"loss={logs['loss']:.4f} | lr={logs.get('learning_rate', 0):.2e} | "
                f"hız={sec_per_step:.2f}s/adım | ETA={eta_min:.1f}dk | VRAM={vram_gb:.2f}GB",
                flush=True,
            )

    def on_step_end(self, args, state, control, **kwargs):
        if self.start_time is None:
            self.start_time = time.time()
        elapsed = time.time() - self.start_time
        if elapsed > self.max_seconds:
            console.print(
                f"\n[bold red]⚠️ [EMNİYET KİLİDİ] {elapsed/3600:.2f} saat doldu, checkpoint kaydedilip durduruluyor...[/]"
            )
            control.should_training_stop = True
            control.should_save = True


def format_to_chatml(dataset, tokenizer):
    def _apply(batch):
        texts = []
        for msgs in batch["messages"]:
            if isinstance(msgs, str):
                msgs = json.loads(msgs)
            # Filter out empty system message if user-only anchor so Qwen template stays clean
            cleaned_msgs = []
            for m in msgs:
                if m["role"] == "system" and not m["content"].strip():
                    continue
                cleaned_msgs.append(m)
            txt = tokenizer.apply_chat_template(
                cleaned_msgs,
                tokenize=False,
                add_generation_prompt=False,
            )
            texts.append(txt)
        return {"text": texts}

    ds = dataset.map(
        _apply,
        batched=True,
        batch_size=500,
        remove_columns=[c for c in dataset.column_names if c != "text"],
        desc="ChatML Formatlama",
    )
    return ds.filter(lambda x: len(x["text"].strip()) > 0)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--max-steps", type=int, default=None, help="Override max_steps (smoke test için)")
    parser.add_argument("--no-save", action="store_true", help="Smoke test modunda diske adaptör yazma")
    args = parser.parse_args()

    console.print(
        Panel(
            "[bold cyan]Nur-CyberSec v2 — %100 Gerçek Dünya QLoRA Eğitimi[/]\n"
            "Base: Qwen2.5-Coder-7B-Instruct-bnb-4bit | EOS: <|im_end|> (151645) | Response-Only Loss",
            border_style="cyan",
        )
    )

    gc.collect()
    if torch.cuda.is_available():
        torch.cuda.empty_cache()
        gpu_name = torch.cuda.get_device_name(0)
        free_gb, total_gb = [x / (1024**3) for x in torch.cuda.mem_get_info(0)]
        console.print(f"[bold green]🖥️  GPU: {gpu_name} | Boş VRAM: {free_gb:.2f} GB / {total_gb:.2f} GB[/]")
    else:
        console.print("[bold red]❌ CUDA GPU bulunamadı![/]")
        sys.exit(1)

    config = load_config()
    model_cfg = config.get("model", {})
    lora_cfg = config.get("lora", {})
    train_cfg = config.get("training", {})

    base_model_name = model_cfg.get("base_model", "unsloth/Qwen2.5-Coder-7B-Instruct-bnb-4bit")
    max_seq_length = int(model_cfg.get("max_seq_length", 2048))
    seed = int(train_cfg.get("seed", 3407))

    # 1. Load Base Model & Native Tokenizer
    console.print(f"\n[bold yellow]🤖 1. Temel Model Yükleniyor:[/] [cyan]{base_model_name}[/]")
    model, tokenizer = FastLanguageModel.from_pretrained(
        model_name=base_model_name,
        max_seq_length=max_seq_length,
        dtype=model_cfg.get("dtype", None),
        load_in_4bit=bool(model_cfg.get("load_in_4bit", True)),
    )
    console.print(
        f"[bold green]✅ Model yüklendi | EOS Token: {repr(tokenizer.eos_token)} (ID={tokenizer.eos_token_id})[/]"
    )

    # 2. Inject LoRA Adapters
    model = FastLanguageModel.get_peft_model(
        model,
        r=int(lora_cfg.get("r", 16)),
        target_modules=lora_cfg.get(
            "target_modules",
            ["q_proj", "k_proj", "v_proj", "o_proj", "gate_proj", "up_proj", "down_proj"],
        ),
        lora_alpha=int(lora_cfg.get("lora_alpha", 32)),
        lora_dropout=0,
        bias="none",
        use_gradient_checkpointing="unsloth",
        random_state=seed,
        use_rslora=bool(lora_cfg.get("use_rslora", False)),
    )

    # 3. Load Real-World Train & Val Datasets
    train_file = PROCESSED_DIR / "nur_realworld_train.jsonl"
    val_file = PROCESSED_DIR / "nur_realworld_val.jsonl"
    if not train_file.exists():
        console.print(f"[bold red]❌ Gerçek dünya eğitim verisi bulunamadı: {train_file}[/]")
        sys.exit(1)

    raw_train = load_dataset("json", data_files=str(train_file), split="train")
    raw_val = load_dataset("json", data_files=str(val_file), split="train") if val_file.exists() else None

    train_ds = format_to_chatml(raw_train, tokenizer)
    val_ds = format_to_chatml(raw_val, tokenizer) if raw_val is not None else None
    console.print(
        f"[bold green]✅ Veri Seti Hazır: {len(train_ds):,} Train"
        + (f" + {len(val_ds):,} Validation[/]" if val_ds is not None else "[/]")
    )

    # 4. SFTConfig & SFTTrainer (packing=False + train_on_responses_only)
    max_steps = args.max_steps if args.max_steps is not None else int(train_cfg.get("max_steps", -1))
    output_dir = str(PROJECT_ROOT / train_cfg.get("output_dir", "outputs/checkpoints_v2"))

    sft_args = SFTConfig(
        output_dir=output_dir,
        dataset_text_field="text",
        max_seq_length=max_seq_length,
        dataset_num_proc=1,
        packing=False,
        per_device_train_batch_size=int(train_cfg.get("per_device_train_batch_size", 2)),
        per_device_eval_batch_size=2,
        gradient_accumulation_steps=int(train_cfg.get("gradient_accumulation_steps", 4)),
        num_train_epochs=float(train_cfg.get("num_train_epochs", 1.5)),
        max_steps=max_steps,
        learning_rate=float(train_cfg.get("learning_rate", 1.5e-4)),
        lr_scheduler_type=train_cfg.get("lr_scheduler_type", "cosine"),
        warmup_ratio=float(train_cfg.get("warmup_ratio", 0.04)),
        weight_decay=float(train_cfg.get("weight_decay", 0.01)),
        optim=train_cfg.get("optim", "paged_adamw_8bit"),
        fp16=not torch.cuda.is_bf16_supported(),
        bf16=torch.cuda.is_bf16_supported(),
        logging_steps=1 if (max_steps and max_steps <= 10) else int(train_cfg.get("logging_steps", 10)),
        eval_strategy="steps" if (val_ds is not None and (max_steps <= 0 or max_steps >= 200)) else "no",
        eval_steps=int(train_cfg.get("eval_steps", 200)),
        save_strategy="no" if args.no_save else "steps",
        save_steps=int(train_cfg.get("save_steps", 200)),
        save_total_limit=int(train_cfg.get("save_total_limit", 2)),
        seed=seed,
        report_to="none",
    )

    cb = TimeoutAndProgressCallback(max_hours=float(train_cfg.get("max_training_hours", 9.0)))

    trainer = SFTTrainer(
        model=model,
        processing_class=tokenizer,
        train_dataset=train_ds,
        eval_dataset=val_ds,
        args=sft_args,
        callbacks=[cb],
    )

    # CRITICAL: Compute loss ONLY on assistant response + <|im_end|> EOS token!
    trainer = train_on_responses_only(
        trainer,
        instruction_part="<|im_start|>user\n",
        response_part="<|im_start|>assistant\n",
    )

    # Verify label masking on Sample 0 before training starts!
    sample0_labels = [x for x in trainer.train_dataset[0]["labels"] if x != -100]
    masked_count = sum(1 for x in trainer.train_dataset[0]["labels"] if x == -100)
    console.print(
        f"[bold green]🔒 Response-Only Mask Doğrulandı (Örnek #0):[/] "
        f"{masked_count} soru tokenı maskelendi (-100), {len(sample0_labels)} cevap tokenı aktif | "
        f"Son aktif token ID={sample0_labels[-2:]} (151645 = <|im_end|>)"
    )

    # 5. Train!
    t0 = time.time()
    trainer_stats = trainer.train()
    elapsed = time.time() - t0

    console.print(
        f"\n[bold green]✅ Eğitim Tamamlandı! Süre: {elapsed/3600:.2f} saat ({elapsed/60:.1f} dk) | "
        f"Final Loss: {trainer_stats.training_loss:.4f}[/]"
    )

    if args.no_save:
        console.print("[yellow]ℹ️ Smoke test (--no-save) tamamlandı, disk kaydı atlandı.[/]")
        return

    # 6. Backup old v1 adapter safely & save new v2 adapter
    primary_adapter = PROJECT_ROOT / "outputs" / "lora_adapter"
    v1_backup = PROJECT_ROOT / "outputs" / "lora_adapter_v1_backup"
    v2_adapter = PROJECT_ROOT / "outputs" / "lora_adapter_v2"

    if primary_adapter.exists() and not v1_backup.exists():
        shutil.move(str(primary_adapter), str(v1_backup))
        console.print(f"[dim]Eski v1 adaptörü yedeklendi: {v1_backup}[/]")

    model.save_pretrained(str(primary_adapter))
    tokenizer.save_pretrained(str(primary_adapter))
    model.save_pretrained(str(v2_adapter))
    tokenizer.save_pretrained(str(v2_adapter))

    stats_file = PROJECT_ROOT / "outputs" / "training_stats_v2.json"
    with open(stats_file, "w", encoding="utf-8") as f:
        json.dump(
            {
                "model_name": "Nur-CyberSec-v2",
                "base_model": base_model_name,
                "dataset_size": len(train_ds),
                "val_size": len(val_ds) if val_ds is not None else 0,
                "final_loss": float(trainer_stats.training_loss),
                "total_steps": trainer_stats.global_step,
                "duration_seconds": round(elapsed, 2),
                "duration_hours": round(elapsed / 3600, 3),
                "timestamp": datetime.now().isoformat(),
            },
            f,
            indent=2,
            ensure_ascii=False,
        )
    console.print(f"[bold green]💾 Yeni Nur v2 LoRA adaptörü kaydedildi: {primary_adapter}[/]")


if __name__ == "__main__":
    main()
