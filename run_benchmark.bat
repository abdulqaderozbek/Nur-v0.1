@echo off
chcp 65001 >nul
title Nur-CyberSec vs Frontier Models Benchmark Testi
cd /d "%~dp0"

echo ======================================================================
echo    NUR-CYBERSEC: AMİRAL GEMİSİ LLM BENCHMARK VE KIYASLAMA TESTİ
echo    Rakipler: Gemini 3.8, ChatGPT 5.1, GLM 5.3, Claude Opus 4.8
echo ======================================================================
echo.

if not exist "venv\Scripts\python.exe" (
    echo [HATA] Python sanal ortami bulunamadi!
    pause
    exit /b 1
)

echo [*] Benchmark Testi Baslatiliyor...
.\venv\Scripts\python.exe benchmark\run_benchmark.py %*

echo.
echo [*] Islem tamamlandi. Raporlar 'reports' klasorunde olusturuldu.
pause
