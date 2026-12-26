@echo off
title Nur-CyberSec v3 (Qwen3-14B Reasoning + Agent)
cd /d "%~dp0"
set OLLAMA_FLASH_ATTENTION=1
set OLLAMA_KV_CACHE_TYPE=q8_0
echo =======================================================
echo  Nur-CyberSec v3 (Qwen3-14B Reasoning) Baslatiliyor...
echo =======================================================
call .\venv\Scripts\python.exe scripts\start_ui.py
pause
