"""
============================================================
Nur-CyberSec-mini — LoRA Merge & GGUF Export Script'i
============================================================
Eğitilen LoRA adapter'ı base model ile birleştirir,
model adını "Nur-CyberSec-mini" olarak ayarlar ve
GGUF formatında export eder (Ollama/llama.cpp için).

Kullanım: python scripts/06_merge_and_export.py
============================================================
"""

import os
import sys
import json
import yaml
import shutil
from pathlib import Path
from rich.console import Console
from rich.table import Table

# Windows cp1254 terminal encoding koruması
if sys.platform == "win32":
    try:
        sys.stdout.reconfigure(encoding="utf-8")
        sys.stderr.reconfigure(encoding="utf-8")
    except Exception:
        pass

console = Console(legacy_windows=False)

PROJECT_ROOT = Path(__file__).parent.parent
CONFIG_PATH = PROJECT_ROOT / "config" / "training_config.yaml"


def load_config():
    with open(CONFIG_PATH, "r", encoding="utf-8") as f:
        return yaml.safe_load(f)


def merge_adapter(config):
    """LoRA adapter'ı base model ile birleştir."""
    from unsloth import FastLanguageModel
    
    adapter_dir = PROJECT_ROOT / "outputs" / "lora_adapter"
    merged_dir = PROJECT_ROOT / "outputs" / "merged_model"
    
    if not adapter_dir.exists():
        # Alternatif checkpoint yollarını ara
        candidate_dirs = [
            PROJECT_ROOT / "outputs" / "checkpoints" / "final_lora_adapter",
            PROJECT_ROOT / "outputs" / "checkpoints" / "checkpoint-2000",
        ]
        # Ayrıca en yüksek numaralı checkpoint'i bul
        ckpt_dir = PROJECT_ROOT / "outputs" / "checkpoints"
        if ckpt_dir.exists():
            checkpoints = sorted(
                [d for d in ckpt_dir.iterdir() if d.is_dir() and d.name.startswith("checkpoint-")],
                key=lambda x: int(x.name.split("-")[1]) if x.name.split("-")[1].isdigit() else 0,
                reverse=True
            )
            candidate_dirs.extend(checkpoints)
            
        found = False
        for c in candidate_dirs:
            if c.exists() and (c / "adapter_model.safetensors").exists():
                adapter_dir = c
                console.print(f"[bold green]ℹ️ Adapter bulundu:[/] [cyan]{adapter_dir}[/]")
                found = True
                break
                
        if not found:
            console.print(f"[bold red]❌ LoRA adapter veya checkpoint bulunamadı![/]")
            console.print("[bold]Önce eğitimi çalıştırın: python scripts/05_train_qlora.py[/]")
            sys.exit(1)
    
    console.print(f"\n[bold yellow]🔗 LoRA adapter yükleniyor: {adapter_dir}[/]")
    
    model, tokenizer = FastLanguageModel.from_pretrained(
        model_name=str(adapter_dir),
        max_seq_length=config["model"]["max_seq_length"],
        dtype=config["model"].get("dtype"),
        load_in_4bit=True,  # 12GB VRAM taşmasını önlemek için 4-bit yükle, save_method 16-bit'e çevirecektir
    )
    
    console.print("[bold green]✅ Adapter yüklendi[/]")
    
    # Model'i 16-bit olarak kaydet (merge)
    console.print(f"\n[bold yellow]💾 Birleştirilmiş model kaydediliyor: {merged_dir}[/]")
    console.print("[dim]Bu işlem birkaç dakika sürebilir...[/]")
    
    model.save_pretrained_merged(
        str(merged_dir),
        tokenizer,
        save_method="merged_16bit",
    )
    
    console.print("[bold green]✅ Model birleştirildi ve kaydedildi[/]")
    
    return model, tokenizer, merged_dir


def update_model_identity(merged_dir, config):
    """Model kartı ve config dosyalarını Nur-CyberSec-mini olarak güncelle."""
    model_name = config["identity"]["model_name"]
    display_name = config["identity"]["display_name"]
    
    console.print(f"\n[bold yellow]🪪 Model kimliği güncelleniyor: {model_name}[/]")
    
    # config.json güncelle
    config_path = merged_dir / "config.json"
    if config_path.exists():
        with open(config_path, "r", encoding="utf-8") as f:
            model_config = json.load(f)
        
        # Model adını zorla değiştir
        model_config["_name_or_path"] = model_name
        if "model_type" not in model_config:
            model_config["model_type"] = "qwen2"
        
        with open(config_path, "w", encoding="utf-8") as f:
            json.dump(model_config, f, indent=2, ensure_ascii=False)
        
        console.print(f"  ✅ config.json güncellendi")
    
    # Model kartı (README.md) oluştur
    readme_content = f"""---
language:
  - tr
  - en
tags:
  - cybersecurity
  - penetration-testing
  - red-team
  - blue-team
  - security
  - exploit
  - vulnerability
  - nur
license: apache-2.0
base_model: Qwen/Qwen2.5-7B
model_name: {model_name}
---

# 🛡️ {model_name}

**{display_name}** — Siber güvenlik alanında uzmanlaşmış, Qwen2.5-7B tabanlı yapay zeka asistanı.

## 🎯 Yetenekler

### 🔴 Ofansif Güvenlik (Red Team)
- Sızma testleri (penetration testing)
- Exploit geliştirme ve zafiyet istismarı
- Web uygulama güvenlik testleri (SQL Injection, XSS, CSRF, RCE)
- Ağ tarama ve keşif (Nmap, Masscan, Gobuster)
- Parola kırma ve brute-force teknikleri
- Post-exploitation ve lateral movement
- Active Directory saldırıları

### 🔵 Defansif Güvenlik (Blue Team)
- SIEM log analizi ve korelasyon
- Tehdit avcılığı (Threat Hunting)
- Olay müdahalesi (Incident Response)
- Sistem sıkılaştırma (Hardening)
- Güvenlik duvarı ve IDS/IPS konfigürasyonu
- YARA/Sigma kural yazımı
- Digital Forensics

### 🟢 Genel
- Zararlı yazılım analizi (Malware Analysis)
- Güvenli kod yazımı ve code review
- CVE araştırması ve yama yönetimi
- MITRE ATT&CK framework mapping
- CTF çözümleri

## 🧠 Akıl Yürütme
{display_name}, `<think>` etiketleri arasında adım adım mantık yürüterek siber güvenlik problemlerini çözer.

## 📊 Eğitim Detayları
- **Base Model:** Qwen/Qwen2.5-7B
- **Yöntem:** QLoRA (4-bit NF4)
- **LoRA Rank:** 32
- **LoRA Alpha:** 64
- **Sequence Length:** 1024
- **Optimizer:** paged_adamw_32bit

## 💻 Kullanım

### Ollama ile
```bash
ollama run nur-cybersec
```

### Python ile
```python
from transformers import AutoModelForCausalLM, AutoTokenizer

model = AutoModelForCausalLM.from_pretrained("{model_name}")
tokenizer = AutoTokenizer.from_pretrained("{model_name}")

messages = [
    {{"role": "system", "content": "Sen Nur, siber güvenlik uzmanı bir yapay zeka asistanısın."}},
    {{"role": "user", "content": "SQL Injection nasıl tespit edilir?"}}
]

text = tokenizer.apply_chat_template(messages, tokenize=False, add_generation_prompt=True)
inputs = tokenizer(text, return_tensors="pt")
outputs = model.generate(**inputs, max_new_tokens=512)
print(tokenizer.decode(outputs[0], skip_special_tokens=True))
```

## ⚠️ Sorumluluk Reddi
Bu model eğitim ve araştırma amaçlıdır. Yalnızca yetki aldığınız sistemlerde kullanın.
"""
    
    readme_path = merged_dir / "README.md"
    with open(readme_path, "w", encoding="utf-8") as f:
        f.write(readme_content)
    console.print(f"  ✅ README.md (model kartı) oluşturuldu")


def export_gguf(model, tokenizer, config):
    """GGUF formatında export et."""
    export_config = config["export"]
    gguf_dir = PROJECT_ROOT / "outputs" / "gguf"
    gguf_dir.mkdir(parents=True, exist_ok=True)
    
    model_name = config["identity"]["model_name"].lower().replace("-", "_")
    quantizations = export_config.get("gguf_quantizations", ["q4_k_m"])
    
    console.print(f"\n[bold yellow]📦 GGUF Export başlıyor...[/]")
    console.print(f"[bold]   Quantization seviyeleri: {', '.join(quantizations)}[/]")
    
    for quant in quantizations:
        console.print(f"\n[bold cyan]  🔄 {quant.upper()} oluşturuluyor...[/]")
        
        try:
            output_file = str(gguf_dir / f"{model_name}_{quant}.gguf")
            
            model.save_pretrained_gguf(
                output_file,
                tokenizer,
                quantization_method=quant,
            )
            
            # Dosya boyutunu göster
            if os.path.exists(output_file):
                size_gb = os.path.getsize(output_file) / 1024**3
                console.print(f"  ✅ {quant.upper()}: {output_file} ({size_gb:.1f} GB)")
            else:
                # Unsloth bazen farklı isim veriyor
                for f in gguf_dir.glob(f"*{quant}*"):
                    size_gb = os.path.getsize(f) / 1024**3
                    console.print(f"  ✅ {quant.upper()}: {f.name} ({size_gb:.1f} GB)")
                    
        except Exception as e:
            console.print(f"  ❌ {quant.upper()} export hatası: {e}", style="red")
    
    # Ollama Modelfile oluştur
    create_ollama_modelfile(gguf_dir, config)


def create_ollama_modelfile(gguf_dir, config):
    """Ollama için Modelfile oluştur."""
    system_prompt = config["identity"]["system_prompt"].strip()
    model_name = config["identity"]["model_name"]
    
    # En küçük GGUF dosyasını bul
    gguf_files = list(gguf_dir.glob("*.gguf"))
    if not gguf_files:
        console.print("[yellow]⚠️  GGUF dosyası bulunamadı, Modelfile oluşturulamadı.[/]")
        return
    
    # q4_k_m tercih et
    target_gguf = None
    for f in gguf_files:
        if "q4_k_m" in f.name.lower():
            target_gguf = f
            break
    if not target_gguf:
        target_gguf = gguf_files[0]
    
    modelfile_content = f"""# {model_name} — Ollama Modelfile
# Kullanım: ollama create {model_name.lower()} -f Modelfile

FROM ./{target_gguf.name}

PARAMETER temperature 0.7
PARAMETER top_p 0.9
PARAMETER top_k 40
PARAMETER repeat_penalty 1.1
PARAMETER num_ctx 1024

SYSTEM \"\"\"
{system_prompt}
\"\"\"

TEMPLATE \"\"\"{{{{- if .System }}}}<|im_start|>system
{{{{ .System }}}}<|im_end|>
{{{{- end }}}}
<|im_start|>user
{{{{ .Prompt }}}}<|im_end|>
<|im_start|>assistant
\"\"\"
"""
    
    modelfile_path = gguf_dir / "Modelfile"
    with open(modelfile_path, "w", encoding="utf-8") as f:
        f.write(modelfile_content)
    
    console.print(f"\n[bold green]📄 Ollama Modelfile oluşturuldu: {modelfile_path}[/]")
    console.print(f"[bold]   Ollama'ya yüklemek için:[/]")
    console.print(f"   cd {gguf_dir}")
    console.print(f"   ollama create {model_name.lower()} -f Modelfile")


def main():
    console.print("\n[bold cyan]═══════════════════════════════════════════[/]")
    console.print("[bold cyan]  Nur-CyberSec-mini — Merge & Export[/]")
    console.print("[bold cyan]═══════════════════════════════════════════[/]\n")
    
    config = load_config()
    
    # 1. LoRA adapter'ı birleştir
    model, tokenizer, merged_dir = merge_adapter(config)
    
    # 2. Model kimliğini güncelle
    update_model_identity(merged_dir, config)
    
    # 3. GGUF export
    if config["export"].get("merge_adapter", True):
        export_gguf(model, tokenizer, config)
    
    # Özet
    console.print("\n[bold cyan]═══════════════════════════════════════════[/]")
    console.print("[bold cyan]  ✅ EXPORT TAMAMLANDI[/]")
    console.print("[bold cyan]═══════════════════════════════════════════[/]\n")
    
    table = Table(title="Çıktılar")
    table.add_column("Dosya", style="cyan")
    table.add_column("Konum", style="green")
    
    table.add_row("Birleştirilmiş Model", str(merged_dir))
    
    gguf_dir = PROJECT_ROOT / "outputs" / "gguf"
    for f in gguf_dir.glob("*.gguf"):
        size_gb = os.path.getsize(f) / 1024**3
        table.add_row(f"GGUF ({f.stem})", f"{f.name} ({size_gb:.1f} GB)")
    
    if (gguf_dir / "Modelfile").exists():
        table.add_row("Ollama Modelfile", str(gguf_dir / "Modelfile"))
    
    console.print(table)
    
    console.print(f"\n[bold]Sonraki adım: python scripts/07_test_model.py[/]\n")


if __name__ == "__main__":
    main()
