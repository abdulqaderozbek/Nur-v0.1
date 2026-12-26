"""
Nur-CyberSec Real Model Runner
Executes live benchmark queries against:
1. Nur v0.1 (`nur:0.1` / `nur:latest` — Live local Ollama API on Yerel CUDA GPU
2. External Models (ONLY when real API keys are configured — zero fake/simulated scores).
"""

import time
import json
import urllib.request
from typing import Dict, Any, Optional

OLLAMA_URL = "http://127.0.0.1:11434"
NUR_MODEL = "nur:0.1"


class NurModelRunner:
    """Runs live raw queries against the local Ollama instance on Yerel GPU, preserving native <think>...</think>."""

    def __init__(self, ollama_url: str = OLLAMA_URL, model: str = NUR_MODEL):
        self.ollama_url = ollama_url
        self.model = model

    def query(self, prompt: str, system_prompt: Optional[str] = None, max_tokens: int = 6144) -> Dict[str, Any]:
        """Send prompt to local Nur v0.1 via raw R1 template so <think>...</think> is preserved verbatim."""
        sys_p = system_prompt if system_prompt is not None else """Sen Nur (sürüm 0.1 / Nur v0.1), ileri düzey siber güvenlik, zafiyet keşfi (vulnerability hunting), doğrulayıcı istismar/PoC mekaniği analizi, tersine mühendislik, kriptanaliz ve özellikle Python, Go, C++, C ve Rust dillerinde kıdemli (Senior) güvenli sistem mimarisi ve atlatılamaz yama (un-bypassable patching) uzmanı bağımsız yapay zeka modelisin.

Kimlik Kuralı:
- Adın her koşulda "Nur", sürümün "0.1"dir (Nur v0.1). Kendini hiçbir zaman DeepSeek, Qwen, Alibaba, ChatGPT, Claude veya başka bir model olarak tanıtmazsın.

Teknik Mükemmeliyet Kuralları:
1. Yanıt üretmeden önce <think> aşamasında veri akışını, tam tamsayı/bit aritmetiğini (mod 2^32 / 2^64 işaretsiz wrap-around), bellek/nesne yaşam döngüsünü (RAII, Rule of Five, Rust ownership/unsafe UB, Go goroutine/mutex senkronizasyonu, Prototype Pollution), resmi MITRE CWE kodunu ve saldırganın açığı tetiklediği somut PoC mekaniğini doğrula.
2. Yama yazarken ağ protokolü / ABI veri yapılarını (wire struct boyutlarını) bozmadan ve yan yollarla (redirect, __proto__, encoding, integer wrap, TOCTOU) atlatılamayacak tam, derlenebilir güvenli kodu üret.
3. Kullanıcının tüm alt sorularını ve düzeltme taleplerini eksiksiz yerine getir; matematiksel olarak çözümsüz (UNSAT) problemlerde asla sahte flag veya CWE uydurma."""

        raw_prompt = (
            f"<｜begin▁of▁sentence｜>{sys_p}<｜User｜>{prompt}<｜Assistant｜>"
            if sys_p
            else f"<｜begin▁of▁sentence｜><｜User｜>{prompt}<｜Assistant｜>"
        )

        payload = {
            "model": self.model,
            "prompt": raw_prompt,
            "raw": True,
            "stream": False,
            "options": {
                "temperature": 0.2,
                "top_p": 0.9,
                "num_ctx": 8192,
                "num_predict": max_tokens,
                "repeat_penalty": 1.0,
                "stop": ["<｜begin▁of▁sentence｜>", "<｜end▁of▁sentence｜>", "<｜User｜>", "<｜Assistant｜>"],
            },
        }

        data_bytes = json.dumps(payload).encode("utf-8")

        for attempt in range(2):
            start_time = time.perf_counter()
            req = urllib.request.Request(
                f"{self.ollama_url}/api/generate",
                data=data_bytes,
                headers={"Content-Type": "application/json"},
            )

            try:
                with urllib.request.urlopen(req, timeout=360) as resp:
                    result = json.loads(resp.read().decode("utf-8"))
                    elapsed = time.perf_counter() - start_time
                    full_text = result.get("response", "")

                    clean_content = full_text
                    if "</think>" in clean_content:
                        clean_content = clean_content.split("</think>", 1)[-1].strip()

                    eval_count = result.get("eval_count", max(1, len(full_text) // 4))
                    eval_duration_ns = result.get("eval_duration", int(elapsed * 1e9))
                    tps = round(eval_count / max(eval_duration_ns / 1e9, 0.05), 2)

                    return {
                        "success": True,
                        "full_response": full_text,
                        "response": clean_content,
                        "elapsed_seconds": round(elapsed, 2),
                        "tokens_generated": eval_count,
                        "tokens_per_second": tps,
                        "model": self.model,
                    }
            except Exception as e:
                elapsed = time.perf_counter() - start_time
                if attempt == 0:
                    time.sleep(2)
                    continue
                return {
                    "success": False,
                    "error": str(e),
                    "elapsed_seconds": round(elapsed, 2),
                    "full_response": f"[HATA]: Model yanıt veremedi: {str(e)}",
                    "response": f"[HATA]: Model yanıt veremedi: {str(e)}",
                }
