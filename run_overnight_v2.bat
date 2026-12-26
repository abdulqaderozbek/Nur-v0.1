@echo off
chcp 65001 >nul
title Nur-CyberSec v2 — Gece Boyu %100 Gercek Dunya Egitim Hatti
cd /d "%~dp0"

echo ===========================================================================
echo    NUR-CYBERSEC v2: SIFIRDAN %100 GERCEK DUNYA QLoRA EGITIM VE DAGITIM HATTI
echo    Temel Model : Qwen2.5-Coder-7B-Instruct-bnb-4bit
echo    Veri Seti   : 9,664 Gercek Dunya Ornegi + Sarsilmaz Nur Kimligi
echo ===========================================================================
echo.

.\venv\Scripts\python.exe scripts\08_overnight_pipeline.py
pause
