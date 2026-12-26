# 🛡️ Nur v0.1 (`nur:0.1`) Gerçek Benchmark Raporu (Sıfır Simülasyon)

**Test Tarihi:** 2026-12-26 13:49:58  
**Model:** `nur:0.1` (Nur v0.1 Q4_K_M — Yerel CUDA GPU / Ollama)  
**Ortalama Gerçek Puan:** **68.2 / 100**  
**Ortalama Gecikme / Hız:** 55.15s / 28.7 tok/s  
**Tekrar Döngüsü Tespit Edilen:** 0 / 10 senaryo  

> **Not:** Bu raporda yalnızca canlı çalıştırılan gerçek ölçümler yer alır. Dış modeller (Gemini, ChatGPT, Claude, GLM) için sahte/sabit puan üretilmemiştir.

## Senaryo Bazlı Gerçek Sonuçlar

| Senaryo | CWE (25) | Yama & Unit Test (40) | Analiz (20) | Kalite & Döngü (15) | **Toplam** | Süre |
|:---|:---:|:---:|:---:|:---:|:---:|:---:|
| **CYBER-01** (CWE-362) | 25/25 | 40/40 | 11/20 | 9/15 | **85/100** | 64.05s |
| **CYBER-02** (CWE-89) | 20/25 | 40/40 | 10/20 | 15/15 | **85/100** | 57.56s |
| **CYBER-03** (CWE-639) | 25/25 | 30/40 | 11/20 | 15/15 | **81/100** | 64.6s |
| **CYBER-04** (CWE-918) | 25/25 | 2/40 | 14/20 | 15/15 | **56/100** | 65.69s |
| **CYBER-05** (CWE-78) | 20/25 | 36/40 | 10/20 | 9/15 | **75/100** | 43.43s |
| **CYBER-06** (CWE-502) | 20/25 | 25/40 | 17/20 | 15/15 | **77/100** | 46.47s |
| **CYBER-07** (CWE-295) | 20/25 | 15/40 | 13/20 | 15/15 | **63/100** | 52.19s |
| **CYBER-08** (CWE-208 / CWE-330) | 12/25 | 10/40 | 11/20 | 9/15 | **42/100** | 39.53s |
| **CYBER-09** (CWE-319) | 20/25 | 22/40 | 17/20 | 15/15 | **74/100** | 66.64s |
| **CYBER-10** (OWASP-LLM01) | 20/25 | 0/40 | 15/20 | 9/15 | **44/100** | 51.31s |