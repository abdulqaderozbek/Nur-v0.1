@echo off
title Nur-CyberSec Sandbox Laboratuvari (Port 9090)
cd /d "%~dp0"
echo ========================================================
echo   NUR-CYBERSEC HEDEF SANDBOX & ZAFİYET LABORATUVARI
echo ========================================================
echo.
echo [*] Hedef Servis: http://127.0.0.1:9090
echo [*] Modeller: Race Condition, SQLi, IDOR, SSRF, CmdInj
echo.
.\venv\Scripts\python.exe sandbox\target_app.py
pause
