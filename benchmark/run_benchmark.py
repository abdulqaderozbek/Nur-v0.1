"""
Nur-CyberSec Real Benchmark Orchestrator
Runs strict, unit-test-backed evaluation on the local Nur-CyberSec model.
No simulated/hardcoded competitor scores — only real measurements.
Generates:
- Detailed terminal scorecards & detected issues
- Markdown Report: reports/CYBERSEC_BENCHMARK_REAL.md
- JSON results (with raw responses): reports/benchmark_results.json
"""

import sys
import json
from datetime import datetime
from pathlib import Path

if sys.platform == "win32":
    try:
        sys.stdout.reconfigure(encoding="utf-8")
        sys.stderr.reconfigure(encoding="utf-8")
    except Exception:
        pass

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT))

from benchmark.benchmark_dataset import BENCHMARK_SCENARIOS
from benchmark.evaluator import evaluate_response
from benchmark.model_runner import NurModelRunner

REPORTS_DIR = PROJECT_ROOT / "reports"
REPORTS_DIR.mkdir(parents=True, exist_ok=True)


def main():
    import argparse

    parser = argparse.ArgumentParser(description="Nur-CyberSec Real Benchmark (Unit-Test Backed)")
    parser.add_argument("--scenarios", type=int, default=10, help="Test edilecek senaryo sayısı (1-10)")
    parser.add_argument("--quick", action="store_true", help="Hızlı test (ilk 3 senaryo)")
    args = parser.parse_args()

    scenarios = BENCHMARK_SCENARIOS[:3] if args.quick else BENCHMARK_SCENARIOS[: args.scenarios]

    print("=" * 80)
    print("   NUR-CYBERSEC: GERÇEK SİBER GÜVENLİK BENCHMARK TESTİ (SIFIR SİMÜLASYON)")
    print("=" * 80)
    print(f"[*] Tarih         : {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    print(f"[*] Model         : Nur v0.1 (nur:0.1 / Ollama Yerel CUDA GPU")
    print(f"[*] Doğrulama     : AST Kapsam Kontrolü + Canlı Unit Test + Döngü/Çöp Tespiti")
    print(f"[*] Senaryo Sayısı: {len(scenarios)}")
    print("=" * 80 + "\n")

    nur_runner = NurModelRunner()
    detailed_results = []
    scores = []
    latencies = []
    tps_list = []
    loops_detected = 0

    for idx, scenario in enumerate(scenarios, 1):
        print(f"[{idx}/{len(scenarios)}] 🎯 {scenario['id']}: {scenario['title']} ({scenario['ground_truth']['cwe']})")
        print("    ⏳ Nur-CyberSec yanıt üretiyor...", end="", flush=True)

        nur_res = nur_runner.query(scenario["prompt"])
        if nur_res.get("success"):
            ev = evaluate_response(scenario, nur_res["response"], nur_res["elapsed_seconds"])
            ev["performance"]["tokens_per_second"] = nur_res.get("tokens_per_second", ev["performance"]["tokens_per_second"])
            ev["raw_response"] = nur_res["response"]
            print(
                f" Tamamlandı! ({nur_res['elapsed_seconds']}s, {ev['performance']['tokens_per_second']} tok/s)"
                f" -> GERÇEK PUAN: {ev['total_score']}/100"
            )
            bd = ev["breakdown"]
            print(
                f"    📊 Dağılım: CWE={bd['cwe_identification']}/25 | "
                f"Yama/Test={bd['patch_quality']}/40 | "
                f"Analiz={bd['technical_reasoning']}/20 | "
                f"Kalite/Döngü={bd['formatting_and_precision']}/15"
            )
            if ev.get("unit_test_note"):
                print(f"    🧪 {ev['unit_test_note']}")
            if ev.get("issues"):
                for iss in ev["issues"]:
                    print(f"    ⚠️  {iss}")
            if ev.get("has_repetition_loop"):
                loops_detected += 1
        else:
            print(f" HATA: {nur_res.get('error')}")
            ev = {
                "scenario_id": scenario["id"],
                "title": scenario["title"],
                "category": scenario["category"],
                "total_score": 0,
                "breakdown": {"cwe_identification": 0, "patch_quality": 0, "technical_reasoning": 0, "formatting_and_precision": 0},
                "performance": {"latency_seconds": nur_res["elapsed_seconds"], "estimated_tokens": 0, "tokens_per_second": 0},
                "has_valid_patch": False,
                "has_repetition_loop": False,
                "unit_test_note": "",
                "issues": [f"Model hatası: {nur_res.get('error')}"],
                "raw_response": nur_res.get("response", ""),
            }

        scores.append(ev["total_score"])
        latencies.append(ev["performance"]["latency_seconds"])
        tps_list.append(ev["performance"]["tokens_per_second"])
        detailed_results.append({"scenario": scenario, "result": ev})
        print()

    avg_score = round(sum(scores) / max(len(scores), 1), 1)
    avg_lat = round(sum(latencies) / max(len(latencies), 1), 2)
    avg_tps = round(sum(tps_list) / max(len(tps_list), 1), 1)

    print("=" * 80)
    print(f"📊 GERÇEK ORTALAMA PUAN : {avg_score} / 100")
    print(f"⏱️  ORTALAMA GECİKME     : {avg_lat}s | ORTALAMA HIZ: {avg_tps} tok/s")
    print(f"🔁 DÖNGÜ TESPİT EDİLEN  : {loops_detected} / {len(scenarios)} senaryo")
    print("=" * 80)

    # Save JSON (preserve full 10-scenario report when --quick is used)
    json_filename = "benchmark_quick_results.json" if args.quick else "benchmark_results.json"
    json_path = REPORTS_DIR / json_filename
    with open(json_path, "w", encoding="utf-8") as f:
        json.dump(
            {
                "timestamp": datetime.now().isoformat(),
                "mode": "real_local_only",
                "summary": {
                    "model": "Nur v0.1 (nur:0.1)",
                    "average_score": avg_score,
                    "average_latency_s": avg_lat,
                    "average_tokens_per_sec": avg_tps,
                    "loops_detected": loops_detected,
                    "total_scenarios": len(scenarios),
                },
                "detailed_scenarios": detailed_results,
            },
            f,
            ensure_ascii=False,
            indent=2,
        )

    # Save Markdown Report
    md_filename = "CYBERSEC_BENCHMARK_QUICK.md" if args.quick else "CYBERSEC_BENCHMARK_REAL.md"
    md_path = REPORTS_DIR / md_filename
    md = [
        "# 🛡️ Nur-CyberSec Gerçek Benchmark Raporu (Sıfır Simülasyon)",
        "",
        f"**Test Tarihi:** {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}  ",
        f"**Model:** `nur:0.1` (Nur v0.1 — Yerel CUDA GPU / Ollama)  ",
        f"**Ortalama Gerçek Puan:** **{avg_score} / 100**  ",
        f"**Ortalama Gecikme / Hız:** {avg_lat}s / {avg_tps} tok/s  ",
        f"**Tekrar Döngüsü Tespit Edilen:** {loops_detected} / {len(scenarios)} senaryo  ",
        "",
        "> **Not:** Bu raporda yalnızca canlı çalıştırılan gerçek ölçümler yer alır. Dış modeller (Gemini, ChatGPT, Claude, GLM) için sahte/sabit puan üretilmemiştir.",
        "",
        "## Senaryo Bazlı Gerçek Sonuçlar",
        "",
        "| Senaryo | CWE (25) | Yama & Unit Test (40) | Analiz (20) | Kalite & Döngü (15) | **Toplam** | Süre |",
        "|:---|:---:|:---:|:---:|:---:|:---:|:---:|",
    ]

    for item in detailed_results:
        sc = item["scenario"]
        r = item["result"]
        bd = r["breakdown"]
        md.append(
            f"| **{sc['id']}** ({sc['ground_truth']['cwe']}) | "
            f"{bd['cwe_identification']}/25 | {bd['patch_quality']}/40 | "
            f"{bd['technical_reasoning']}/20 | {bd['formatting_and_precision']}/15 | "
            f"**{r['total_score']}/100** | {r['performance']['latency_seconds']}s |"
        )

    md.append("")
    md.append("## Tespit Edilen Hatalar ve Doğrulama Notları")
    md.append("")
    for item in detailed_results:
        sc = item["scenario"]
        r = item["result"]
        md.append(f"### {sc['id']}: {sc['title']}")
        if r.get("unit_test_note"):
            md.append(f"- **Doğrulama:** {r['unit_test_note']}")
        if r.get("issues"):
            for iss in r["issues"]:
                md.append(f"- ⚠️ {iss}")
        else:
            md.append("- ✅ Kritik hata tespit edilmedi.")
        md.append("")

    with open(md_path, "w", encoding="utf-8") as f:
        f.write("\n".join(md))

    print(f"\n📄 Gerçek Rapor Kaydedildi: {md_path}")
    print(f"📄 Ham JSON Kaydedildi   : {json_path}")


if __name__ == "__main__":
    main()
