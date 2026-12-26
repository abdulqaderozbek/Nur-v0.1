"""
============================================================
Nur-CyberSec-mini — Native GGUF Conversion & Quantization
============================================================
Converts outputs/merged_model directly to GGUF format using
llama.cpp converter and quantizes to Q4_K_M for Ollama.
============================================================
"""

import os
import sys
import subprocess
import time
from pathlib import Path
from rich.console import Console

if sys.platform == "win32":
    try:
        sys.stdout.reconfigure(encoding="utf-8")
        sys.stderr.reconfigure(encoding="utf-8")
    except Exception:
        pass

console = Console(legacy_windows=False)
PROJECT_ROOT = Path(__file__).parent.parent
MERGED_DIR = PROJECT_ROOT / "outputs" / "merged_model"
GGUF_DIR = PROJECT_ROOT / "outputs" / "gguf"
GGUF_DIR.mkdir(parents=True, exist_ok=True)

PYTHON_EXE = sys.executable
CONVERTER_SCRIPT = Path(os.path.expanduser(r"~/.unsloth/llama.cpp/convert_hf_to_gguf.py"))
QUANTIZER_EXE = Path(os.path.expanduser(r"~/.unsloth/llama.cpp/build/bin/Release/llama-quantize.exe"))

console.print("\n[bold cyan]══════════════════════════════════════════════════[/]")
console.print("[bold cyan]  📦 Nur-CyberSec-mini GGUF Paketleme Başlıyor[/]")
console.print("[bold cyan]══════════════════════════════════════════════════[/]\n")

console.print(f"[bold]Girdi Modeli:[/] {MERGED_DIR}")
console.print(f"[bold]Çıktı Dizini:[/] {GGUF_DIR}")
console.print(f"[bold]Converter:[/]    {CONVERTER_SCRIPT}")
console.print(f"[bold]Quantizer:[/]    {QUANTIZER_EXE}")

if not MERGED_DIR.exists():
    console.print(f"[bold red]❌ Merged model bulunamadı: {MERGED_DIR}[/]")
    sys.exit(1)

if not CONVERTER_SCRIPT.exists() or not QUANTIZER_EXE.exists():
    console.print(f"[bold red]❌ llama.cpp araçları eksik![/]")
    sys.exit(1)

# Adım 1: HuggingFace Safetensors -> BF16 GGUF
bf16_gguf = GGUF_DIR / "nur_cybersec_mini_bf16.gguf"
console.print(f"\n[bold yellow]🚀 [Adım 1/3] HF Modelinden BF16 GGUF üretiliyor...[/]")
console.print(f"[dim]Bu işlem yaklaşık 1-2 dakika sürebilir...[/]")

t0 = time.time()
convert_cmd = [
    str(PYTHON_EXE),
    str(CONVERTER_SCRIPT),
    str(MERGED_DIR),
    "--outfile", str(bf16_gguf),
    "--outtype", "bf16",
    "--verbose",
]

# Run from llama.cpp dir so gguf-py imports work smoothly
res1 = subprocess.run(convert_cmd, cwd=str(CONVERTER_SCRIPT.parent))
if res1.returncode != 0 or not bf16_gguf.exists():
    console.print(f"[bold red]❌ BF16 GGUF dönüştürme başarısız oldu (kod: {res1.returncode})[/]")
    sys.exit(1)

size1_gb = os.path.getsize(bf16_gguf) / 1024**3
console.print(f"[bold green]✅ [1/3] BF16 GGUF başarıyla oluşturuldu:[/] {bf16_gguf.name} ({size1_gb:.2f} GB) [{time.time() - t0:.1f}s]")

# Adım 2: BF16 GGUF -> Q4_K_M Quantization
q4_gguf = GGUF_DIR / "nur_cybersec_mini_q4_k_m.gguf"
console.print(f"\n[bold yellow]⚡ [Adım 2/3] Q4_K_M Seviyesine Kuantize Ediliyor (Ollama Formatı)...[/]")
console.print(f"[dim]Bu işlem yaklaşık 1-2 dakika sürebilir...[/]")

t1 = time.time()
quant_cmd = [
    str(QUANTIZER_EXE),
    str(bf16_gguf),
    str(q4_gguf),
    "Q4_K_M",
]

res2 = subprocess.run(quant_cmd, cwd=str(QUANTIZER_EXE.parent))
if res2.returncode != 0 or not q4_gguf.exists():
    console.print(f"[bold red]❌ Q4_K_M kuantizasyon başarısız oldu (kod: {res2.returncode})[/]")
    sys.exit(1)

size2_gb = os.path.getsize(q4_gguf) / 1024**3
console.print(f"[bold green]✅ [2/3] Q4_K_M GGUF başarıyla oluşturuldu:[/] {q4_gguf.name} ({size2_gb:.2f} GB) [{time.time() - t1:.1f}s]")

# Adım 3: Geçici BF16 dosyasını temizle (14GB disk tasarrufu)
console.print(f"\n[bold yellow]🧹 [Adım 3/3] Geçici dosyalar temizleniyor...[/]")
try:
    os.remove(bf16_gguf)
    console.print(f"[dim]Geçici BF16 dosyası ({size1_gb:.2f} GB) silindi, disk alanı korundu.[/]")
except Exception as e:
    console.print(f"[dim]Geçici dosya silinemedi: {e}[/]")

# Ollama Modelfile oluştur (Tam ChatML .Messages destekli + Sarsılmaz Nur Kimliği)
modelfile_path = GGUF_DIR / "Modelfile"
modelfile_content = """# Nur-CyberSec v2 — Ollama Modelfile
FROM ./nur_cybersec_mini_q4_k_m.gguf

PARAMETER temperature 0.25
PARAMETER top_p 0.85
PARAMETER top_k 40
PARAMETER repeat_penalty 1.12
PARAMETER num_ctx 8192
PARAMETER stop "<|im_start|>"
PARAMETER stop "<|im_end|>"
PARAMETER stop "<|endoftext|>"

SYSTEM \"\"\"Sen Nur adında, siber güvenlik, kaynak kodu zafiyet analizi (CWE/CVE) ve güvenli yazılım geliştirme alanında uzmanlaşmış bir yapay zeka modelisin. Sorulan dilde net, doğru CWE/CVE sınıflandırmalarıyla ve tüm import/değişken tanımları eksiksiz, doğrudan çalıştırılabilir güvenli kod yamalarıyla yanıt verirsin.\"\"\"

TEMPLATE \"\"\"{{- if .Messages }}
{{- if or .System .Tools }}<|im_start|>system
{{- if .System }}
{{ .System }}
{{- end }}<|im_end|>
{{ end }}
{{- range $i, $_ := .Messages }}
{{- $last := eq (len (slice $.Messages $i)) 1 -}}
<|im_start|>{{ .Role }}
{{ .Content }}{{ if not $last }}<|im_end|>
{{ end }}
{{- if $last }}<|im_end|>
<|im_start|>assistant
{{ end }}
{{- end }}
{{- else }}
{{- if .System }}<|im_start|>system
{{ .System }}<|im_end|>
{{ end }}{{ if .Prompt }}<|im_start|>user
{{ .Prompt }}<|im_end|>
{{ end }}<|im_start|>assistant
{{ .Response }}{{ if .Response }}<|im_end|>{{ end }}
{{- end }}\"\"\"
"""

with open(modelfile_path, "w", encoding="utf-8") as f:
    f.write(modelfile_content)

console.print(f"[bold green]📄 Ollama Modelfile oluşturuldu:[/] {modelfile_path}")

console.print("\n[bold cyan]══════════════════════════════════════════════════[/]")
console.print(f"[bold green]  🎉 TÜM GGUF PAKETLEME İŞLEMLERİ BAŞARIYLA TAMAMLANDI![/]")
console.print(f"[bold green]  Nihai Model:[/] [cyan]{q4_gguf.name} ({size2_gb:.2f} GB)[/]")
console.print("[bold cyan]══════════════════════════════════════════════════[/]\n")
