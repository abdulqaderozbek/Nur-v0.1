@echo off
title Nur-CyberSec: Guvenlik Dogrulama ve Yama Cercevesi (5 Ajanli Pipeline)
cd /d "%~dp0"
echo ======================================================================
echo   NUR-CYBERSEC: ASENKRON GUVENLIK DOGRULAMA VE YAMA ORKESTRATORU
echo ======================================================================
echo.
echo [*] Hedef Laboratuvar : http://127.0.0.1:9090
echo [*] Ajan Sayisi       : 5 (Recon, Analiz, Pentest, Yama, Rapor)
echo [*] Motor             : nur:latest (Ollama - RTX 3060 12GB)
echo.
.\venv\Scripts\python.exe framework\security_framework.py --target http://127.0.0.1:9090
echo.
echo ======================================================================
echo [*] Islem tamamlandi. Olusturulan raporu 'reports/' klasorunde bulabilirsiniz.
pause
