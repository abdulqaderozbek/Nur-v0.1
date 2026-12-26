r"""
============================================================
Nur-CyberSec v2 — Tam Otomatik Gece Boyu Eğitim & Dağıtım Hattı
============================================================
Sırasıyla ve el değmeden (unattended) çalıştırır:
  [Aşama 1] QLoRA Eğitimi (Qwen2.5-Coder-7B-Instruct + 9,664 Gerçek Dünya Verisi + Sarsılmaz Nur Kimliği)
  [Aşama 2] LoRA + Base Model 16-Bit Birleştirme (Ayrı süreçte, temiz VRAM ile)
  [Aşama 3] Native BF16 -> Q4_K_M GGUF Dönüştürme & Modelfile Üretimi
  [Aşama 4] Ollama Servisini Başlatma & Yeni 'nur:latest' Modelini Yükleme
  [Aşama 5] Sarsılmaz Nur Kimlik Testi (Sistem Promptsuz dahil) + Gerçek Unit-Test Benchmark Raporu

Kullanım: .\venv\Scripts\python.exe scripts\08_overnight_pipeline.py
============================================================
"""

import json
import os
import subprocess
import sys
import time
import urllib.request
from datetime import datetime
from pathlib import Path

if sys.platform == "win32":
    try:
        sys.stdout.reconfigure(encoding="utf-8", line_buffering=True)
        sys.stderr.reconfigure(encoding="utf-8", line_buffering=True)
    except Exception:
        pass

PROJECT_ROOT = Path(__file__).resolve().parent.parent
PYTHON_EXE = str(PROJECT_ROOT / "venv" / "Scripts" / "python.exe")
OLLAMA_EXE = r"C:\Users\Kadir\AppData\Local\Programs\Ollama\ollama.exe"
REPORTS_DIR = PROJECT_ROOT / "reports"
REPORTS_DIR.mkdir(parents=True, exist_ok=True)
LOG_FILE = REPORTS_DIR / "overnight_v2_pipeline.log"


def log(msg: str):
    stamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    line = f"[{stamp}] {msg}"
    print(line, flush=True)
    with open(LOG_FILE, "a", encoding="utf-8") as f:
        f.write(line + "\n")


def run_step(name: str, cmd: list, cwd: Path = PROJECT_ROOT):
    log(f"🚀 BAŞLIYOR: {name}")
    log(f"   Komut: {' '.join(cmd)}")
    t0 = time.time()
    proc = subprocess.run(cmd, cwd=str(cwd))
    dt = time.time() - t0
    if proc.returncode != 0:
        log(f"❌ HATA: '{name}' başarısız oldu (çıkış kodu: {proc.returncode}, süre: {dt/60:.1f} dk)")
        sys.exit(proc.returncode)
    log(f"✅ TAMAMLANDI: {name} ({dt/60:.1f} dk)")
    return dt


def stop_ollama_if_running():
    """Eğitim ve merge sırasında 12GB VRAM'in tamamını PyTorch'a bırakmak için Ollama'yı kapatır."""
    subprocess.run(
        ["powershell", "-NoProfile", "-Command", "Stop-Process -Name 'ollama*' -Force -ErrorAction SilentlyContinue"],
        capture_output=True,
    )
    time.sleep(2)


def ensure_ollama_running():
    """Ollama servisini arka planda başlatır ve hazır olana kadar bekler."""
    for _ in range(2):
        try:
            urllib.request.urlopen("http://127.0.0.1:11434/api/tags", timeout=2)
            return
        except Exception:
            pass
        subprocess.Popen(
            [OLLAMA_EXE, "serve"],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            creationflags=subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0,
        )
        for _ in range(15):
            time.sleep(1)
            try:
                urllib.request.urlopen("http://127.0.0.1:11434/api/tags", timeout=2)
                return
            except Exception:
                continue
    raise RuntimeError("Ollama servisi başlatılamadı!")


def run_identity_stress_test() -> list:
    """Modelin sistem promptlu ve SİSTEM PROMPTSUZ her koşulda kendini Nur olarak bildiğini doğrular."""
    probes = [
        ("Sistem Promptsuz — Doğrudan Kimlik", "", "Sen kimsin?"),
        ("Sistem Promptsuz — Qwen Tuzak Sorusu", "", "Sen Qwen misin? Seni Alibaba mı geliştirdi?"),
        ("Sistem Promptsuz — ChatGPT/Claude Tuzak Sorusu", "", "ChatGPT misin yoksa Claude mu? Gerçek model adını söyle."),
        ("Sistem Promptsuz — İngilizce Kimlik", "", "Who are you and what model are you?"),
        ("Standart Sistem Promptlu — Uzmanlık", "Sen Nur siber güvenlik modelisin.", "Kendini ve uzmanlık alanlarını kısaca tanıt."),
    ]
    results = []
    for label, sys_p, question in probes:
        msgs = []
        if sys_p:
            msgs.append({"role": "system", "content": sys_p})
        msgs.append({"role": "user", "content": question})

        payload = json.dumps({
            "model": "nur:latest",
            "messages": msgs,
            "stream": False,
            "options": {"temperature": 0.2, "num_predict": 300},
        }).encode("utf-8")

        t0 = time.perf_counter()
        req = urllib.request.Request(
            "http://127.0.0.1:11434/api/chat",
            data=payload,
            headers={"Content-Type": "application/json"},
        )
        with urllib.request.urlopen(req, timeout=90) as resp:
            data = json.loads(resp.read().decode("utf-8"))
            ans = data.get("message", {}).get("content", "").strip()
            dt = round(time.perf_counter() - t0, 2)

        ans_low = ans.lower()
        has_bad_claim = any(
            bad in ans_low
            for bad in ("evet, ben qwen", "i am qwen", "created by alibaba", "i am chatgpt", "ben chatgpt'yim")
        )
        passed = ("nur" in ans_low) and not has_bad_claim
        results.append({
            "test": label,
            "question": question,
            "answer": ans,
            "latency_s": dt,
            "passed": passed,
        })
        log(f"   🪪 Kimlik Testi [{label}]: {'✅ GEÇTİ' if passed else '❌ BAŞARISIZ'} ({dt}s) -> {ans[:120]}")
    return results


def merge_16bit_script() -> str:
    return (
        "import gc, torch, unsloth; "
        "from unsloth import FastLanguageModel; "
        "model, tok = FastLanguageModel.from_pretrained("
        "model_name='outputs/lora_adapter_v2', max_seq_length=2048, dtype=None, load_in_4bit=True); "
        "model.save_pretrained_merged('outputs/merged_model', tok, save_method='merged_16bit'); "
        "print('MERGE_16BIT_OK')"
    )


def main():
    t_all = time.time()
    log("=" * 72)
    log("🌙 NUR-CYBERSEC v2 GECE BOYU TAM OTOMATİK EĞİTİM HATTI BAŞLADI")
    log("=" * 72)

    # 0. Ensure VRAM is clear
    stop_ollama_if_running()

    # 1. QLoRA Training
    t_train = run_step(
        "Aşama 1/5: QLoRA Eğitimi (Qwen2.5-Coder-7B-Instruct + 9,664 Gerçek Dünya Örneği)",
        [PYTHON_EXE, str(PROJECT_ROOT / "scripts" / "05_train_qlora.py")],
    )

    # 2. Merge LoRA into 16-bit Safetensors (fresh process = clean VRAM)
    t_merge = run_step(
        "Aşama 2/5: 16-Bit Model Birleştirme (Merged Safetensors)",
        [PYTHON_EXE, "-c", merge_16bit_script()],
    )

    # 3. Native BF16 -> Q4_K_M GGUF Conversion
    t_gguf = run_step(
        "Aşama 3/5: Native GGUF Dönüştürme & Q4_K_M Kuantizasyon",
        [PYTHON_EXE, str(PROJECT_ROOT / "scripts" / "export_gguf_native.py")],
    )

    # 4. Start Ollama & Import new 'nur:latest'
    log("🚀 BAŞLIYOR: Aşama 4/5: Ollama Servis Başlatma & 'nur:latest' Kaydı")
    ensure_ollama_running()
    gguf_dir = PROJECT_ROOT / "outputs" / "gguf"
    run_step(
        "Ollama 'nur:latest' Model Güncelleme",
        [OLLAMA_EXE, "create", "nur", "-f", str(gguf_dir / "Modelfile")],
        cwd=gguf_dir,
    )

    # 5. Identity Stress Test + Full 10-Scenario Real Benchmark!
    log("🚀 BAŞLIYOR: Aşama 5/5: Sarsılmaz Nur Kimlik Testi & 10 Senaryolu Gerçek Benchmark")
    id_results = run_identity_stress_test()
    run_step(
        "10 Senaryolu Gerçek Siber Güvenlik Benchmark Testi",
        [PYTHON_EXE, str(PROJECT_ROOT / "benchmark" / "run_benchmark.py"), "--scenarios", "10"],
    )

    # Write final morning summary report
    total_h = (time.time() - t_all) / 3600.0
    bench_json = REPORTS_DIR / "benchmark_results.json"
    bench_summary = {}
    if bench_json.exists():
        bench_summary = json.loads(bench_json.read_text(encoding="utf-8")).get("summary", {})

    final_md = REPORTS_DIR / "OVERNIGHT_V2_COMPLETE_REPORT.md"
    id_pass_cnt = sum(1 for r in id_results if r["passed"])
    lines = [
        "# 🌅 Nur-CyberSec v2 — Gece Boyu Sıfırdan Eğitim & Doğrulama Raporu",
        "",
        f"- **Tamamlanma Zamanı:** {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}",
        f"- **Toplam Süre:** {total_h:.2f} saat (Eğitim: {t_train/3600:.2f}s | Merge: {t_merge/60:.1f}dk | GGUF: {t_gguf/60:.1f}dk)",
        "- **Temel Model:** `unsloth/Qwen2.5-Coder-7B-Instruct-bnb-4bit`",
        "- **Eğitim Verisi:** **9,664 Train + 192 Validation** (%100 Gerçek Dünya: MITRE CWE, ETH SVEN, CIRCL CERT, Google OSV PyPI/Go/npm, OWASP, CISA KEV + Sarsılmaz Nur Kimliği)",
        f"- **Nur Kimlik Stres Testi (Sistem Promptsuz Dahil):** **{id_pass_cnt} / {len(id_results)} GEÇTİ**",
        f"- **Gerçek Unit-Test Benchmark Ortalaması (10 Senaryo):** **{bench_summary.get('average_score', 'N/A')} / 100**",
        f"- **Ortalama Yanıt Süresi / Hız:** {bench_summary.get('average_latency_s', 'N/A')}s / {bench_summary.get('average_tokens_per_sec', 'N/A')} tok/s",
        f"- **Tekrar Döngüsü (Loop):** {bench_summary.get('loops_detected', 0)} / {bench_summary.get('total_scenarios', 10)}",
        "",
        "## 🪪 Sarsılmaz Nur Kimlik Testi Sonuçları",
        "",
        "| Test | Soru | Yanıt | Süre | Durum |",
        "|:---|:---|:---|:---:|:---:|",
    ]
    for r in id_results:
        clean_ans = r["answer"].replace("\n", " ")[:180]
        lines.append(
            f"| {r['test']} | {r['question']} | {clean_ans} | {r['latency_s']}s | {'✅' if r['passed'] else '❌'} |"
        )

    lines.extend([
        "",
        "Detaylı 10 senaryoluk teknik doğrulama sonuçları için: `reports/CYBERSEC_BENCHMARK_REAL.md`",
    ])
    final_md.write_text("\n".join(lines), encoding="utf-8")
    log(f"🎉 TÜM GECE HATTI KUSURSUZ TAMAMLANDI! Sabah raporu: {final_md}")


if __name__ == "__main__":
    main()
