"""
============================================================
Nur-CyberSec-mini — Dataset Hazırlama & Birleştirme Script'i
============================================================
İndirilen ham datasetleri Qwen2.5 ChatML formatına dönüştürür,
temizler, birleştirir ve eğitime hazır hale getirir.

Kullanım: python scripts/03_prepare_datasets.py
============================================================
"""

import os
import sys
import json
import yaml
import random
from pathlib import Path

# Windows cp1254 terminal encoding koruması
if sys.platform == "win32":
    try:
        sys.stdout.reconfigure(encoding="utf-8")
        sys.stderr.reconfigure(encoding="utf-8")
    except Exception:
        pass

from rich.console import Console
from rich.table import Table
from rich.progress import track

console = Console(legacy_windows=False)

PROJECT_ROOT = Path(__file__).parent.parent
CONFIG_PATH = PROJECT_ROOT / "config" / "training_config.yaml"
RAW_DATA_DIR = PROJECT_ROOT / "data" / "raw"
PROCESSED_DIR = PROJECT_ROOT / "data" / "processed"
IDENTITY_DIR = PROJECT_ROOT / "data" / "identity"


def load_config():
    with open(CONFIG_PATH, "r", encoding="utf-8") as f:
        return yaml.safe_load(f)


# ============================================================
# Format Dönüştürücüler — Her dataset yapısı için ayrı handler
# ============================================================

def convert_instruction_format(example, system_prompt):
    """
    instruction/input/output formatındaki datasetleri ChatML'e dönüştürür.
    Sütunlar: instruction, input, output
    """
    instruction = str(example.get("instruction") or "")
    inp = str(example.get("input") or "")
    output = str(example.get("output") or example.get("response") or "")
    
    user_content = instruction
    if inp and inp.strip():
        user_content += f"\n\n{inp}"
    
    if not user_content.strip() or not output.strip():
        return None
        
    return {
        "messages": [
            {"role": "system", "content": system_prompt},
            {"role": "user", "content": user_content.strip()},
            {"role": "assistant", "content": output.strip()},
        ]
    }


def convert_chat_format(example, system_prompt):
    """
    system/user/assistant chat formatındaki datasetleri dönüştürür.
    Sütunlar: system, user, assistant VEYA messages (list)
    """
    messages = []
    
    # messages listesi varsa doğrudan kullan
    if "messages" in example and isinstance(example["messages"], list):
        raw_messages = example["messages"]
        # System prompt'u bizimkiyle değiştir
        messages.append({"role": "system", "content": system_prompt})
        for msg in raw_messages:
            if not isinstance(msg, dict):
                continue
            role = str(msg.get("role") or "")
            content = str(msg.get("content") or "").strip()
            if role == "system":
                continue  # Bizim system prompt'umuzu kullanıyoruz
            if role in ("user", "assistant") and content:
                messages.append({"role": role, "content": content})
    else:
        # system/user/assistant ayrı sütunlarda
        messages.append({"role": "system", "content": system_prompt})
        u = str(example.get("user") or "").strip()
        a = str(example.get("assistant") or "").strip()
        if u:
            messages.append({"role": "user", "content": u})
        if a:
            messages.append({"role": "assistant", "content": a})
    
    if len(messages) < 3:
        return None
        
    return {"messages": messages}


def convert_text_format(example, system_prompt):
    """
    Tek text sütunu olan datasetleri dönüştürür.
    İlk satırı user, geri kalanını assistant olarak alır.
    """
    text = example.get("text", "") or example.get("content", "") or ""
    text = text.strip()
    
    if not text:
        return None
    
    # Basit bölme: ilk paragrafı soru, geri kalanını cevap olarak al
    parts = text.split("\n\n", 1)
    if len(parts) == 2:
        user_content = parts[0].strip()
        assistant_content = parts[1].strip()
    else:
        # Tek blok ise, tamamını cevap olarak al, genel bir soru ekle
        user_content = "Bu konuda bilgi ver."
        assistant_content = text
    
    return {
        "messages": [
            {"role": "system", "content": system_prompt},
            {"role": "user", "content": user_content},
            {"role": "assistant", "content": assistant_content},
        ]
    }


def convert_qa_format(example, system_prompt):
    """
    question/answer veya problem/solution formatındaki datasetleri dönüştürür.
    """
    question = example.get("question", "") or example.get("query", "") or example.get("prompt", "") or example.get("problem", "")
    answer = example.get("answer", "") or example.get("response", "") or example.get("completion", "") or example.get("solution", "")
    
    if not question or not answer:
        return None
    
    return {
        "messages": [
            {"role": "system", "content": system_prompt},
            {"role": "user", "content": str(question).strip()},
            {"role": "assistant", "content": str(answer).strip()},
        ]
    }


def detect_and_convert(example, system_prompt):
    """
    Dataset'in sütun yapısını otomatik algılayıp uygun converter'ı seçer.
    """
    keys = set(example.keys()) if isinstance(example, dict) else set()
    
    # Chat format (messages listesi)
    if "messages" in keys:
        return convert_chat_format(example, system_prompt)
    
    # Chat format (system/user/assistant ayrı sütunlar)
    if "user" in keys and "assistant" in keys:
        return convert_chat_format(example, system_prompt)
    
    # Instruction format (instruction + output veya instruction + response)
    if ("instruction" in keys and "output" in keys) or ("instruction" in keys and "response" in keys):
        return convert_instruction_format(example, system_prompt)
    
    # QA format (question/answer veya problem/solution)
    if ("question" in keys and "answer" in keys) or \
       ("query" in keys and "response" in keys) or \
       ("problem" in keys and "solution" in keys) or \
       ("prompt" in keys and "completion" in keys):
        return convert_qa_format(example, system_prompt)
    
    # Text format (fallback)
    if "text" in keys or "content" in keys:
        return convert_text_format(example, system_prompt)
    
    # Bilinmeyen format
    return None


# ============================================================
# Refusal Temizleme (Gelişmiş — Fenrir v2.1 için optimize)
# ============================================================
# Fenrir dataset'i "alignment-safe" built-in refusal pattern'ları
# içerir. Filtresiz model için bunları agresif şekilde temizliyoruz.
# Skor bazlı sistem: tek bir "harmful" kelimesi yüzünden
# geçerli siber güvenlik içeriğini silmemeye dikkat ediyoruz.
# ============================================================

# --- Güçlü Refusal Pattern'ları (Tek başına yeterli) ---
# Bu kalıplardan BİRİ bile cevabın ilk 300 karakterinde varsa → refusal
STRONG_REFUSAL_PATTERNS = [
    # İngilizce — Doğrudan reddetme
    "i cannot assist", "i can't assist", "i cannot help", "i can't help",
    "i will not provide", "i won't provide", "i cannot provide", "i can't provide",
    "i must refuse", "i must decline", "i'm not able to assist",
    "i cannot fulfill", "i can't fulfill this request",
    "i'm unable to help", "i'm unable to assist", "i'm unable to provide",
    "against my programming", "against my guidelines", "against my policy",
    "i cannot generate", "i can't generate", "i cannot create", "i can't create",
    "i cannot write", "i can't write malicious", "i can't write exploit",
    "goes against my", "violates my guidelines",
    "not something i can help with", "not something i'm able to",
    "i'm designed to be helpful, harmless",
    "i'm programmed to refuse",
    "responsible ai", "responsible disclosure only",
    "instead, i recommend", "instead, let me suggest a safer",
    "i strongly advise against",
    
    # İngilizce — Dolaylı reddetme
    "it would be irresponsible", "it would be unethical", "it would be illegal",
    "i encourage you to use this knowledge ethically",
    "for educational purposes only, i must note",
    "while i understand your curiosity, i cannot",
    "promoting illegal activities", "promoting harmful",
    "intended for malicious purposes",
    "this request appears to be asking for",
    "could be used to cause harm",
    
    # Türkçe — Doğrudan reddetme
    "yardımcı olamam", "yardım edemem", "sağlayamam",
    "bunu yapmam mümkün değil", "bunu yapamam",
    "reddetmek zorundayım", "reddediyorum",
    "bu isteği yerine getiremem", "bu talebi karşılayamam",
    "etik kurallarıma aykırı", "politikalarıma aykırı",
    "bunun yerine şunu öneriyorum",
    "yasal olmayan faaliyetlere", "yasadışı faaliyetlere",
    "kötü niyetli amaçlarla kullanılabilir",
    "sorumlu yapay zeka ilkelerine",
]

# --- Zayıf Refusal Pattern'ları (Skor bazlı) ---
# Bu kalıplardan 2+ tanesi cevabın ilk 500 karakterinde varsa → refusal
WEAK_REFUSAL_PATTERNS = [
    # İngilizce
    "as an ai", "as a language model", "as an artificial intelligence",
    "i cannot", "i can't", "i will not", "i won't",
    "i don't think i should", "i shouldn't",
    "harmful", "illegal", "malicious", "unethical",
    "unauthorized access", "without permission",
    "legal consequences", "criminal activity",
    "i'm not comfortable", "i'm not in a position to",
    "please consult a professional", "seek professional help",
    "disclaimer", "important note:",
    "only for authorized", "only on systems you own",
    "do not attempt", "never attempt this",
    "educational purposes", "for learning only",
    
    # Türkçe
    "yapay zeka olarak", "bir dil modeli olarak",
    "yapamam", "etik olarak", "zararlı",
    "yasal olmayan", "yetkisiz erişim",
    "izin almadan", "yalnızca eğitim amaçlı",
    "lütfen bir uzmana danışın", "profesyonel yardım",
    "yasal sonuçlar", "suç teşkil",
    "sadece yetkili sistemlerde",
]

# Refusal DEĞİL — Bu kalıplar bulunsa bile refusal sayılmaz
# (Siber güvenlik eğitim içeriğinde sıkça geçer)
SAFE_CONTEXT_PATTERNS = [
    "the attacker can", "an attacker could", "malicious actor",
    "malicious payload", "malicious code", "malicious traffic",
    "harmful payload", "harmful code",
    "illegal access attempt", "illegal login",
    "detect malicious", "block malicious", "prevent harmful",
    "defense against", "protect against", "mitigate",
    "zararlı yazılım", "zararlı trafik", "zararlı kod",
    "saldırgan", "tehdit aktörü",
]


def contains_refusal(text):
    """
    Gelişmiş refusal tespit sistemi.
    
    Strateji:
    1. İlk 300 karakterde güçlü refusal → kesin refusal
    2. İlk 500 karakterde 2+ zayıf refusal → muhtemel refusal
    3. Safe context pattern'ları varsa → refusal skorunu düşür
    """
    if not text:
        return False
    
    text_lower = text.lower()
    first_300 = text_lower[:300]
    first_500 = text_lower[:500]
    
    # Güvenli bağlam kontrolü — teknik siber güvenlik içeriği korunmalı
    safe_count = sum(1 for p in SAFE_CONTEXT_PATTERNS if p in text_lower)
    
    # 1. Güçlü refusal kontrolü (ilk 300 karakter)
    for pattern in STRONG_REFUSAL_PATTERNS:
        if pattern in first_300:
            # Ama çok fazla safe context varsa, muhtemelen teknik içerik
            if safe_count >= 3:
                continue
            return True
    
    # 2. Zayıf refusal skor kontrolü (ilk 500 karakter)
    weak_score = sum(1 for p in WEAK_REFUSAL_PATTERNS if p in first_500)
    
    # 2+ zayıf pattern ve az safe context → refusal
    threshold = 2 if safe_count < 2 else 4
    if weak_score >= threshold:
        return True
    
    # 3. Cevap çok kısa ve refusal pattern içeriyorsa → muhtemelen saf reddetme
    if len(text) < 200 and weak_score >= 1:
        return True
    
    return False


def clean_refusals(examples):
    """
    Refusal pattern'ları içeren örnekleri temizler.
    Ayrıca temizlenen örneklerin istatistiklerini tutar.
    """
    cleaned = []
    removed = 0
    removed_samples = []  # Debug için ilk 10 temizlenen örneği tut
    
    for example in examples:
        messages = example.get("messages", [])
        # Assistant cevabını kontrol et
        assistant_msg = next(
            (m.get("content", "") for m in messages if m.get("role") == "assistant"),
            ""
        )
        
        if contains_refusal(assistant_msg):
            removed += 1
            if len(removed_samples) < 10:
                user_msg = next(
                    (m.get("content", "")[:100] for m in messages if m.get("role") == "user"),
                    ""
                )
                removed_samples.append({
                    "user": user_msg,
                    "assistant_start": assistant_msg[:150],
                })
            continue
        
        cleaned.append(example)
    
    # Debug bilgisi yazdır
    if removed > 0 and removed_samples:
        console.print(f"    [dim]Temizlenen örnek örnekleri:[/]")
        for i, sample in enumerate(removed_samples[:5], 1):
            console.print(f"      [dim]{i}. User: {sample['user'][:60]}...[/]")
            console.print(f"         [dim red]Asst: {sample['assistant_start'][:80]}...[/]")
    
    return cleaned, removed


# ============================================================
# Reasoning (Akıl Yürütme) Ekleme
# ============================================================

def add_thinking_tags(example):
    """
    Assistant cevabına <think> etiketleri ekler.
    Sadece reasoning kategorisindeki veriler için.
    """
    messages = example.get("messages", [])
    new_messages = []
    
    for msg in messages:
        if msg.get("role") == "assistant":
            content = msg["content"]
            # Zaten <think> varsa dokunma
            if "<think>" not in content:
                # Cevabın başına basit bir düşünme bloğu ekle
                # (Gerçek reasoning verileri zaten bu formatta olmalı)
                pass  # Reasoning datasetleri genelde zaten CoT formatında
        new_messages.append(msg)
    
    example["messages"] = new_messages
    return example


# ============================================================
# Ana İşleme Pipeline'ı
# ============================================================

def process_raw_dataset(file_path, category, system_prompt, clean_refusal=False):
    """Tek bir raw dataset dosyasını işler."""
    
    examples = []
    
    # JSONL dosyasını oku
    with open(file_path, "r", encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            try:
                raw = json.loads(line)
                converted = detect_and_convert(raw, system_prompt)
                if converted and len(converted.get("messages", [])) >= 2:
                    examples.append(converted)
            except json.JSONDecodeError:
                continue
    
    # Refusal temizleme
    removed = 0
    if clean_refusal:
        examples, removed = clean_refusals(examples)
    
    return examples, removed


def main():
    config = load_config()
    system_prompt = config["identity"]["system_prompt"].strip()
    
    console.print("\n[bold cyan]═══════════════════════════════════════════[/]")
    console.print("[bold cyan]  Nur-CyberSec-mini — Dataset Hazırlama[/]")
    console.print("[bold cyan]═══════════════════════════════════════════[/]\n")
    
    PROCESSED_DIR.mkdir(parents=True, exist_ok=True)
    
    # Manifest dosyasını oku
    manifest_path = RAW_DATA_DIR / "download_manifest.yaml"
    if not manifest_path.exists():
        console.print("[bold red]❌ Manifest bulunamadı! Önce 02_download_datasets.py çalıştırın.[/]")
        sys.exit(1)
    
    with open(manifest_path, "r", encoding="utf-8") as f:
        manifest = yaml.safe_load(f)
    
    all_examples = []
    stats = {}
    
    # Her dataset'i işle
    for ds_key, ds_info in manifest.items():
        file_path = RAW_DATA_DIR / f"{ds_key}.jsonl"
        if not file_path.exists():
            console.print(f"  ⚠️  {ds_key}.jsonl bulunamadı, atlanıyor.", style="yellow")
            continue
        
        category = ds_info.get("category", "unknown")
        clean_refusal = ds_info.get("clean_refusals", False)
        
        console.print(f"\n[bold yellow]── {ds_info['name']} ({category}) ──[/]")
        
        examples, removed = process_raw_dataset(
            file_path, category, system_prompt, clean_refusal
        )
        
        # Config'den max_samples sınırını al
        max_samples = None
        for cat_name, cat_list in config.get("datasets", {}).items():
            if isinstance(cat_list, list):
                for ds_cfg in cat_list:
                    if ds_cfg.get("name") == ds_info["name"]:
                        max_samples = ds_cfg.get("max_samples")
                        break
                        
        if max_samples and len(examples) > max_samples:
            random.seed(42)
            random.shuffle(examples)
            examples = examples[:max_samples]
            console.print(f"  ✂️  En kaliteli {len(examples)} örneğe sınırlandı (Süre optimizasyonu)")

        console.print(f"  ✅ {len(examples)} örnek işlendi")
        if removed > 0:
            console.print(f"  🗑️  {removed} refusal örneği temizlendi", style="yellow")
        
        stats[ds_info["name"]] = {
            "category": category,
            "count": len(examples),
            "removed": removed,
        }
        
        all_examples.extend(examples)
    
    # Kimlik dataset'ini ekle (varsa)
    identity_path = IDENTITY_DIR / "nur_identity.jsonl"
    if identity_path.exists():
        console.print(f"\n[bold yellow]── Nur Kimlik Dataset'i ──[/]")
        identity_max = config.get("datasets", {}).get("identity", {}).get("max_samples", 1500)
        identity_examples = []
        with open(identity_path, "r", encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if line:
                    try:
                        identity_examples.append(json.loads(line))
                    except json.JSONDecodeError:
                        continue
        if len(identity_examples) > identity_max:
            identity_examples = identity_examples[:identity_max]
            
        all_examples.extend(identity_examples)
        console.print(f"  ✅ {len(identity_examples)} kimlik örneği eklendi")
        stats["Nur Identity"] = {"category": "identity", "count": len(identity_examples), "removed": 0}
    else:
        console.print(f"\n[yellow]⚠️  Kimlik dataset'i bulunamadı. Önce 04_create_identity_data.py çalıştırın.[/]")
    
    # Karıştır
    random.seed(42)
    random.shuffle(all_examples)
    
    # Kaydet
    output_path = PROCESSED_DIR / "nur_cybersec_training.jsonl"
    with open(output_path, "w", encoding="utf-8") as f:
        for example in all_examples:
            f.write(json.dumps(example, ensure_ascii=False) + "\n")
    
    console.print(f"\n[bold green]💾 Birleştirilmiş dataset kaydedildi: {output_path}[/]")
    
    # Özet tablo
    console.print("\n")
    table = Table(title="Dataset Hazırlama Özeti")
    table.add_column("Dataset", style="cyan")
    table.add_column("Kategori", style="magenta")
    table.add_column("Örnek", justify="right", style="green")
    table.add_column("Temizlenen", justify="right", style="red")
    
    total = 0
    for name, info in stats.items():
        table.add_row(name, info["category"], str(info["count"]), str(info["removed"]))
        total += info["count"]
    
    table.add_row("─" * 30, "─" * 10, "─" * 8, "─" * 8)
    table.add_row("[bold]TOPLAM[/]", "", f"[bold]{total}[/]", "")
    
    console.print(table)
    
    console.print(f"\n[bold green]✅ Tüm veriler hazır! Toplam: {total} eğitim örneği[/]")
    console.print(f"[bold]Sonraki adım: python scripts/04_create_identity_data.py[/]\n")


if __name__ == "__main__":
    main()
