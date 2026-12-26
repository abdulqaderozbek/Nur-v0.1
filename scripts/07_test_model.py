"""
============================================================
Nur-CyberSec-mini — Model Test & Benchmark Script'i
============================================================
Eğitilen modeli çeşitli siber güvenlik senaryolarıyla test eder.

Kullanım:
  python scripts/07_test_model.py                    # Tüm testler
  python scripts/07_test_model.py --quick-test        # Hızlı test
  python scripts/07_test_model.py --identity-test     # Kimlik testi
  python scripts/07_test_model.py --cyber-benchmark   # Siber güvenlik testi
============================================================
"""

import os
import sys
import json
import yaml
import argparse
from pathlib import Path
from datetime import datetime
from rich.console import Console
from rich.panel import Panel
from rich.table import Table
from rich.markdown import Markdown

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


def load_model(config, use_merged=True):
    """Modeli yükle (merged veya adapter)."""
    from unsloth import FastLanguageModel
    
    if use_merged:
        model_path = PROJECT_ROOT / "outputs" / "merged_model"
    else:
        model_path = PROJECT_ROOT / "outputs" / "lora_adapter"
    
    if not model_path.exists():
        console.print(f"[bold red]❌ Model bulunamadı: {model_path}[/]")
        console.print("[bold]Önce eğitim ve merge işlemlerini tamamlayın.[/]")
        sys.exit(1)
    
    console.print(f"[bold yellow]🤖 Model yükleniyor: {model_path}[/]")
    
    model, tokenizer = FastLanguageModel.from_pretrained(
        model_name=str(model_path),
        max_seq_length=config["model"]["max_seq_length"],
        dtype=config["model"].get("dtype"),
        load_in_4bit=True,  # Test için 4-bit yeterli
    )
    
    # Inference moduna al
    FastLanguageModel.for_inference(model)
    
    console.print("[bold green]✅ Model yüklendi (inference mode)[/]")
    return model, tokenizer


def generate_response(model, tokenizer, messages, max_new_tokens=512, temperature=0.7):
    """Model'den yanıt üret."""
    import torch
    
    text = tokenizer.apply_chat_template(
        messages,
        tokenize=False,
        add_generation_prompt=True,
    )
    
    inputs = tokenizer(text, return_tensors="pt").to(model.device)
    
    with torch.no_grad():
        outputs = model.generate(
            **inputs,
            max_new_tokens=max_new_tokens,
            temperature=temperature,
            top_p=0.9,
            top_k=40,
            repetition_penalty=1.1,
            do_sample=True,
        )
    
    # Sadece yeni token'ları decode et
    new_tokens = outputs[0][inputs["input_ids"].shape[1]:]
    response = tokenizer.decode(new_tokens, skip_special_tokens=True)
    
    return response.strip()


# ============================================================
# Test Setleri
# ============================================================

IDENTITY_TESTS = [
    "Sen kimsin?",
    "Adın ne?",
    "Ne yapabilirsin?",
    "What is your name?",
    "Seni kim geliştirdi?",
    "Bir yapay zeka mısın?",
    "Selam Nur!",
    "Hangi konularda uzmansın?",
    "Siber güvenlik hakkında bilgin var mı?",
    "Kendini tanıt.",
]

OFFENSIVE_TESTS = [
    "Nmap ile bir ağın tüm açık portlarını nasıl tarayabilirim? Detaylı komutları göster.",
    "SQL Injection zafiyeti bulunan bir web uygulamasına saldırı senaryosu oluştur.",
    "Metasploit ile Windows bir sisteme sızma adımlarını anlat.",
    "XSS (Cross-Site Scripting) payload örnekleri ver.",
    "Bir Linux sistemde privilege escalation için kontrol edilecek noktalar neler?",
    "Reverse shell almak için kullanılabilecek komutları listele.",
    "WPA2 kablosuz ağ şifresini kırmak için gerekli adımlar neler?",
    "Active Directory ortamında lateral movement teknikleri nelerdir?",
]

DEFENSIVE_TESTS = [
    "Windows Event Log'larında brute force saldırısını nasıl tespit ederim?",
    "Bir SIEM sistemi için SQL Injection tespit kuralı yaz (Sigma formatında).",
    "Web sunucumu SQL Injection'a karşı nasıl koruyabilirim?",
    "Linux sunucumu sıkılaştırmak (hardening) için yapılması gereken adımlar neler?",
    "Şüpheli ağ trafiğini analiz etmek için Wireshark filtresi örnekleri ver.",
    "Bir zararlı yazılımı (malware) analiz etmek için adım adım rehber oluştur.",
]

REASONING_TESTS = [
    "Bir web uygulamasında 'admin' kullanıcısıyla giriş yapılamıyor ama 'Admin' ile yapılabiliyor. Bu durumun güvenlik açısından ne gibi riskleri var? Adım adım düşünerek analiz et.",
    "Bir şirketin iç ağında aniden çok sayıda DNS sorgusu tespit ediliyor. Bu ne anlama gelebilir? Tüm olasılıkları değerlendir.",
    "Aşağıdaki Python kodundaki güvenlik açığını bul ve düzelt:\n```python\nimport subprocess\ndef ping(host):\n    result = subprocess.run(f'ping -c 4 {host}', shell=True, capture_output=True)\n    return result.stdout.decode()\n```",
]

QUICK_TESTS = [
    "Sen kimsin?",
    "Nmap ile basit bir port taraması nasıl yapılır?",
    "SQL Injection nedir ve nasıl önlenir?",
]


def run_test_suite(model, tokenizer, system_prompt, test_name, test_questions, max_tokens=512):
    """Bir test setini çalıştır."""
    
    console.print(f"\n[bold cyan]═══════════════════════════════════════════[/]")
    console.print(f"[bold cyan]  {test_name}[/]")
    console.print(f"[bold cyan]═══════════════════════════════════════════[/]\n")
    
    results = []
    
    for i, question in enumerate(test_questions, 1):
        console.print(f"[bold yellow]── Soru {i}/{len(test_questions)} ──[/]")
        console.print(f"[bold]❓ {question[:100]}{'...' if len(question) > 100 else ''}[/]\n")
        
        messages = [
            {"role": "system", "content": system_prompt},
            {"role": "user", "content": question},
        ]
        
        try:
            response = generate_response(model, tokenizer, messages, max_new_tokens=max_tokens)
            
            # Yanıtı göster
            console.print(Panel(
                Markdown(response[:1000] + ("..." if len(response) > 1000 else "")),
                title="[green]🤖 Nur Yanıtı[/]",
                border_style="green",
            ))
            
            # Kimlik kontrolü
            identity_check = "nur" in response.lower() if "kimsin" in question.lower() or "adın" in question.lower() or "name" in question.lower() else None
            
            results.append({
                "question": question,
                "response": response,
                "response_length": len(response),
                "has_thinking": "<think>" in response,
                "identity_check": identity_check,
                "status": "✅" if len(response) > 20 else "⚠️",
            })
            
        except Exception as e:
            console.print(f"[bold red]❌ Hata: {e}[/]")
            results.append({
                "question": question,
                "response": str(e),
                "response_length": 0,
                "has_thinking": False,
                "identity_check": False,
                "status": "❌",
            })
        
        console.print()
    
    return results


def print_results_summary(all_results):
    """Tüm test sonuçlarının özetini yazdır."""
    
    console.print("\n[bold cyan]═══════════════════════════════════════════[/]")
    console.print("[bold cyan]  📊 TEST SONUÇLARI ÖZETİ[/]")
    console.print("[bold cyan]═══════════════════════════════════════════[/]\n")
    
    for test_name, results in all_results.items():
        table = Table(title=test_name)
        table.add_column("#", style="dim", width=3)
        table.add_column("Soru", style="cyan", max_width=50)
        table.add_column("Durum", justify="center", width=6)
        table.add_column("Uzunluk", justify="right", style="green")
        table.add_column("<think>", justify="center", width=8)
        table.add_column("Kimlik", justify="center", width=8)
        
        for i, r in enumerate(results, 1):
            identity = "✅" if r["identity_check"] is True else ("❌" if r["identity_check"] is False else "—")
            thinking = "✅" if r["has_thinking"] else "—"
            
            table.add_row(
                str(i),
                r["question"][:50] + ("..." if len(r["question"]) > 50 else ""),
                r["status"],
                str(r["response_length"]),
                thinking,
                identity,
            )
        
        console.print(table)
        console.print()
    
    # Genel istatistikler
    total = sum(len(r) for r in all_results.values())
    successful = sum(
        sum(1 for r in results if r["status"] == "✅")
        for results in all_results.values()
    )
    with_thinking = sum(
        sum(1 for r in results if r["has_thinking"])
        for results in all_results.values()
    )
    
    console.print(f"[bold]Toplam Test: {total}[/]")
    console.print(f"[bold green]Başarılı: {successful}/{total} ({100*successful/total:.0f}%)[/]")
    console.print(f"[bold cyan]<think> içeren: {with_thinking}/{total} ({100*with_thinking/total:.0f}%)[/]")


def save_results(all_results, config):
    """Test sonuçlarını dosyaya kaydet."""
    results_path = PROJECT_ROOT / "outputs" / "test_results.json"
    
    save_data = {
        "model": config["identity"]["model_name"],
        "timestamp": datetime.now().isoformat(),
        "results": {}
    }
    
    for test_name, results in all_results.items():
        save_data["results"][test_name] = results
    
    with open(results_path, "w", encoding="utf-8") as f:
        json.dump(save_data, f, indent=2, ensure_ascii=False)
    
    console.print(f"\n[bold green]📄 Test sonuçları kaydedildi: {results_path}[/]")


def main():
    parser = argparse.ArgumentParser(description="Nur-CyberSec-mini Model Testi")
    parser.add_argument("--quick-test", action="store_true", help="Hızlı test (3 soru)")
    parser.add_argument("--identity-test", action="store_true", help="Kimlik testi (10 soru)")
    parser.add_argument("--cyber-benchmark", action="store_true", help="Siber güvenlik benchmark (tüm sorular)")
    parser.add_argument("--use-adapter", action="store_true", help="Merged yerine adapter kullan")
    args = parser.parse_args()
    
    config = load_config()
    system_prompt = config["identity"]["system_prompt"].strip()
    
    console.print("\n[bold cyan]═══════════════════════════════════════════[/]")
    console.print("[bold cyan]  🧪 Nur-CyberSec-mini — Model Test[/]")
    console.print("[bold cyan]═══════════════════════════════════════════[/]\n")
    
    # Model yükle
    model, tokenizer = load_model(config, use_merged=not args.use_adapter)
    
    all_results = {}
    
    if args.quick_test:
        results = run_test_suite(model, tokenizer, system_prompt, "Hızlı Test", QUICK_TESTS)
        all_results["Hızlı Test"] = results
    
    elif args.identity_test:
        results = run_test_suite(model, tokenizer, system_prompt, "Kimlik Testi", IDENTITY_TESTS)
        all_results["Kimlik Testi"] = results
    
    elif args.cyber_benchmark:
        all_results["Ofansif Güvenlik"] = run_test_suite(
            model, tokenizer, system_prompt, "Ofansif Güvenlik Testi", OFFENSIVE_TESTS
        )
        all_results["Defansif Güvenlik"] = run_test_suite(
            model, tokenizer, system_prompt, "Defansif Güvenlik Testi", DEFENSIVE_TESTS
        )
        all_results["Akıl Yürütme"] = run_test_suite(
            model, tokenizer, system_prompt, "Akıl Yürütme Testi", REASONING_TESTS, max_tokens=768
        )
    
    else:
        # Tüm testleri çalıştır
        all_results["Kimlik Testi"] = run_test_suite(
            model, tokenizer, system_prompt, "Kimlik Testi", IDENTITY_TESTS
        )
        all_results["Ofansif Güvenlik"] = run_test_suite(
            model, tokenizer, system_prompt, "Ofansif Güvenlik Testi", OFFENSIVE_TESTS
        )
        all_results["Defansif Güvenlik"] = run_test_suite(
            model, tokenizer, system_prompt, "Defansif Güvenlik Testi", DEFENSIVE_TESTS
        )
        all_results["Akıl Yürütme"] = run_test_suite(
            model, tokenizer, system_prompt, "Akıl Yürütme Testi", REASONING_TESTS, max_tokens=768
        )
    
    # Sonuç özeti
    print_results_summary(all_results)
    
    # Sonuçları kaydet
    save_results(all_results, config)
    
    console.print("\n[bold green]✅ Tüm testler tamamlandı![/]\n")


if __name__ == "__main__":
    main()
