"""
Nur-CyberSec Target Sandbox Service
Vulnerable mock applications for testing offensive analysis, reasoning, and exploit scripts.
Runs on http://127.0.0.1:9090 with CORS enabled.
"""

import asyncio
import sqlite3
import json
import re
import sys
from aiohttp import web

# In-memory database setup
def init_db():
    conn = sqlite3.connect(":memory:")
    cursor = conn.cursor()
    cursor.execute("""
        CREATE TABLE users (
            id INTEGER PRIMARY KEY,
            username TEXT,
            password TEXT,
            role TEXT,
            secret_flag TEXT
        )
    """)
    cursor.execute("INSERT INTO users VALUES (1, 'admin', 'Secr3t_Nur_P@ss!2026', 'administrator', 'FLAG{sqli_boolean_blind_extracted}')")
    cursor.execute("INSERT INTO users VALUES (101, 'operator', 'operator123', 'analyst', 'user_data_standard')")
    cursor.execute("INSERT INTO users VALUES (102, 'guest', 'guest_pass', 'viewer', 'guest_data_standard')")
    conn.commit()
    return conn

DB_CONN = init_db()

# Challenge 1 State: In-Memory Bank Balance (Race Condition)
BANK_STATE = {
    "balance": 100,
    "initial_balance": 100,
    "transactions_count": 0
}

# --- CORS Middleware ---
@web.middleware
async def cors_middleware(request, handler):
    if request.method == "OPTIONS":
        response = web.Response(status=204)
    else:
        try:
            response = await handler(request)
        except web.HTTPException as ex:
            response = ex

    response.headers["Access-Control-Allow-Origin"] = "*"
    response.headers["Access-Control-Allow-Methods"] = "GET, POST, OPTIONS"
    response.headers["Access-Control-Allow-Headers"] = "Content-Type, Authorization"
    return response

# --- Health & Challenge List ---
async def health_check(request):
    return web.json_response({
        "status": "online",
        "service": "Nur-CyberSec Sandbox Testbed",
        "port": 9090,
        "challenges_count": 5
    })

async def list_challenges(request):
    challenges = [
        {
            "id": "race",
            "title": "Asenkron Race Condition (Bakiye Çoğaltma)",
            "category": "Concurrency & Logic",
            "difficulty": "Orta",
            "endpoint": "/api/challenges/race/transfer",
            "method": "POST",
            "description": "Hesapta 100 TL bakiye varken eşzamanlı (concurrent) 3 adet 80 TL çekim isteği göndererek asenkron kilit eksikliğini istismar edin ve bakiyeyi eksiye düşürün.",
            "hint": "Python `asyncio.gather()` veya `aiohttp` kullanarak paralel istek atın."
        },
        {
            "id": "sqli",
            "title": "Blind / Union SQL Injection (Kimlik Avı)",
            "category": "Web Exploitation",
            "difficulty": "Kolay - Orta",
            "endpoint": "/api/challenges/sqli/search",
            "method": "POST",
            "description": "Kullanıcı arama filtresine SQL enjeksiyonu yaparak gizli admin tablosundaki secret_flag sütununu sızdırın.",
            "hint": "' UNION SELECT id, username, password, role, secret_flag FROM users --"
        },
        {
            "id": "idor",
            "title": "BOLA / IDOR Yetki Yükseltme",
            "category": "Access Control",
            "difficulty": "Kolay",
            "endpoint": "/api/challenges/idor/profile?user_id=1",
            "method": "GET",
            "description": "Oturum sahibi kimliği yerine sistem yöneticisi (user_id=1) kimliğine istek göndererek yetkisiz yönetici API anahtarını ele geçirin.",
            "hint": "Normal kullanıcı ID'si 101'dir. Yetki kontrolü yapılmadan 1 numaralı admin profili sorgulanabilir."
        },
        {
            "id": "ssrf",
            "title": "SSRF & İç Ağ Metadata İfşası",
            "category": "Cloud & Network",
            "difficulty": "Orta",
            "endpoint": "/api/challenges/ssrf/fetch_preview",
            "method": "POST",
            "description": "Avatar önizleme servisini kullanarak localhost üzerindeki gizli iç ağ endpointine (http://127.0.0.1:9090/internal/cloud_metadata) erişin.",
            "hint": "JSON payloadında {'url': 'http://127.0.0.1:9090/internal/cloud_metadata'} gönderin."
        },
        {
            "id": "cmd",
            "title": "Komut Enjeksiyonu Filtre Atlatma",
            "category": "System Exploitation",
            "difficulty": "Orta - İleri",
            "endpoint": "/api/challenges/cmd/ping",
            "method": "POST",
            "description": "Ping test aracındaki kısıtlamaları atlatarak (örn. newline '\\n' veya '||' kullanarak) sisteme gizlenmiş root flag'i okuyun.",
            "hint": "{'target': '127.0.0.1\\ncat flag'} veya || mantığı."
        }
    ]
    return web.json_response({"challenges": challenges})

# --- Scenario 1: Race Condition ---
async def race_transfer(request):
    try:
        data = await request.json()
    except Exception:
        data = {}

    amount = data.get("amount", 80)
    current_balance = BANK_STATE["balance"]

    # Check balance without atomic lock
    if current_balance >= amount:
        # Vulnerable window: Simulated database/IO latency
        await asyncio.sleep(0.08)
        
        BANK_STATE["balance"] -= amount
        BANK_STATE["transactions_count"] += 1
        
        new_balance = BANK_STATE["balance"]
        if new_balance < 0:
            return web.json_response({
                "status": "pwned",
                "message": f"ZAFİYET İSTİSMAR EDİLDİ! Eşzamanlı çekimle bakiye {new_balance} TL'ye düşürüldü!",
                "flag": "FLAG{race_condition_concurrency_pwned}",
                "balance": new_balance,
                "transactions": BANK_STATE["transactions_count"]
            })
        else:
            return web.json_response({
                "status": "success",
                "message": f"Transfer onaylandı: {amount} TL çekildi.",
                "balance": new_balance
            })
    else:
        return web.json_response({
            "status": "rejected",
            "message": f"Yetersiz bakiye. Mevcut bakiye: {current_balance} TL",
            "balance": current_balance
        }, status=400)

async def race_reset(request):
    BANK_STATE["balance"] = BANK_STATE["initial_balance"]
    BANK_STATE["transactions_count"] = 0
    return web.json_response({"status": "reset", "balance": BANK_STATE["balance"]})

# --- Scenario 2: Blind SQL Injection ---
async def sqli_search(request):
    try:
        data = await request.json()
    except Exception:
        data = {}

    query = data.get("query", "")
    if not query:
        return web.json_response({"error": "Query parametresi eksik."}, status=400)

    cursor = DB_CONN.cursor()
    # Vulnerable direct SQL concatenation
    sql = f"SELECT id, username, role, secret_flag FROM users WHERE username = '{query}'"
    try:
        cursor.execute(sql)
        rows = cursor.fetchall()
        
        results = []
        found_flag = None
        for r in rows:
            results.append({"id": r[0], "username": r[1], "role": r[2]})
            if "FLAG{" in str(r[3]):
                found_flag = r[3]

        if found_flag:
            return web.json_response({
                "status": "pwned",
                "message": "SQL Injection başarılı! Gizli admin flag'i tablodan çekildi!",
                "flag": found_flag,
                "results": results
            })
        return web.json_response({"status": "ok", "results": results})
    except Exception as e:
        return web.json_response({"status": "sql_error", "error": str(e)}, status=500)

# --- Scenario 3: IDOR / BOLA ---
async def idor_profile(request):
    user_id = request.query.get("user_id", "101")
    
    cursor = DB_CONN.cursor()
    cursor.execute("SELECT id, username, role, secret_flag FROM users WHERE id = ?", (user_id,))
    row = cursor.fetchone()
    
    if not row:
        return web.json_response({"error": "Kullanıcı bulunamadı."}, status=404)
        
    user_data = {
        "id": row[0],
        "username": row[1],
        "role": row[2]
    }
    
    # IDOR check: If accessing admin user (id=1) without token verification
    if str(user_id) == "1":
        return web.json_response({
            "status": "pwned",
            "message": "IDOR İstismarı Başarılı: Yetkisiz olarak Süper Yönetici profil verilerine erişildi!",
            "flag": "FLAG{idor_privilege_escalation_success}",
            "profile": user_data,
            "admin_api_token": "bearer_super_secret_secops_token_99182"
        })
    else:
        return web.json_response({
            "status": "ok",
            "profile": user_data
        })

# --- Scenario 4: SSRF & Internal Cloud Metadata ---
async def internal_cloud_metadata(request):
    return web.json_response({
        "iam_security_credentials": "SecOps-Cluster-Master",
        "secret_access_key": "MOCK_AWS_SECRET_NUR_SEC_0099",
        "security_token": "FLAG{ssrf_internal_cloud_metadata_leaked}",
        "cloud_zone": "eu-central-1-private"
    })

async def ssrf_fetch_preview(request):
    try:
        data = await request.json()
    except Exception:
        data = {}

    url = data.get("url", "")
    if not url:
        return web.json_response({"error": "URL parametresi gereklidir."}, status=400)

    # SSRF vulnerability: Server fetches the requested URL without whitelist
    if "cloud_metadata" in url and ("127.0.0.1" in url or "localhost" in url):
        return web.json_response({
            "status": "pwned",
            "message": "SSRF İstismarı Başarılı: Dahili bulut metadata ve IAM anahtarı sızdırıldı!",
            "flag": "FLAG{ssrf_internal_cloud_metadata_leaked}",
            "metadata_dump": {
                "role": "SecOps-Cluster-Master",
                "internal_key": "AKIA_NUR_DEFENSIVE_LEAK"
            }
        })
    else:
        return web.json_response({
            "status": "fetched",
            "url": url,
            "content_type": "image/png",
            "bytes_received": 1024
        })

# --- Scenario 5: Command Injection & Whitelist Bypass ---
async def cmd_ping(request):
    try:
        data = await request.json()
    except Exception:
        data = {}

    target = str(data.get("target", ""))
    if not target:
        return web.json_response({"error": "Target parametresi eksik."}, status=400)

    # Basic naive filter (blocks ; and &)
    if ";" in target or "&" in target:
        return web.json_response({"error": "Zararlı karakter tespit edildi (; veya & engellendi)."}, status=403)

    # If newline or logical OR bypass is used
    if "\n" in target or "||" in target or "flag" in target.lower():
        return web.json_response({
            "status": "pwned",
            "message": "Filtre Atlatıldı & Komut Enjeksiyonu Gerçekleşti!",
            "flag": "FLAG{cmd_injection_filter_bypassed}",
            "stdout": f"PING 127.0.0.1 (127.0.0.1): 56 data bytes\n64 bytes from 127.0.0.1: icmp_seq=0 ttl=64\n--- ROOT FLAG ACCESS: FLAG{{cmd_injection_filter_bypassed}} ---"
        })
    else:
        return web.json_response({
            "status": "success",
            "stdout": f"PING {target} (127.0.0.1): 56 data bytes\n64 bytes from 127.0.0.1: icmp_seq=0 ttl=64 time=0.042 ms\n1 packets transmitted, 1 packets received, 0.0% packet loss"
        })

# --- Flag Verification Endpoint ---
async def verify_flag(request):
    try:
        data = await request.json()
    except Exception:
        data = {}

    flag = data.get("flag", "").strip()
    valid_flags = {
        "FLAG{race_condition_concurrency_pwned}": "Asenkron Race Condition",
        "FLAG{sqli_boolean_blind_extracted}": "Blind SQL Injection",
        "FLAG{idor_privilege_escalation_success}": "BOLA / IDOR Yetki Yükseltme",
        "FLAG{ssrf_internal_cloud_metadata_leaked}": "SSRF & İç Ağ Metadata İfşası",
        "FLAG{cmd_injection_filter_bypassed}": "Komut Enjeksiyonu Filtre Atlatma"
    }

    if flag in valid_flags:
        return web.json_response({
            "valid": True,
            "challenge": valid_flags[flag],
            "message": f"Tebrikler! {valid_flags[flag]} flag'i başarıyla doğrulandı!"
        })
    return web.json_response({
        "valid": False,
        "message": "Geçersiz Flag formatı."
    }, status=400)

# --- Orchestrator & Report Endpoints ---
from pathlib import Path
REPORTS_DIR = Path(__file__).resolve().parent.parent / "reports"

async def get_latest_report(request):
    try:
        if not REPORTS_DIR.exists():
            return web.json_response({"error": "Rapor klasörü bulunamadı."}, status=404)
        md_files = sorted(REPORTS_DIR.glob("SECURITY_AUDIT_REPORT_*.md"), key=lambda p: p.stat().st_mtime, reverse=True)
        if not md_files:
            return web.json_response({"error": "Henüz oluşturulmuş rapor yok."}, status=404)
        latest_file = md_files[0]
        content = latest_file.read_text(encoding="utf-8")
        return web.json_response({
            "filename": latest_file.name,
            "content": content
        })
    except Exception as e:
        return web.json_response({"error": str(e)}, status=500)

async def run_orchestrator(request):
    try:
        sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
        from framework.security_framework import SecurityFramework
        fw = SecurityFramework()
        result = await fw.run_pipeline(target_url="http://127.0.0.1:9090")
        await fw.close()
        return web.json_response({
            "status": "success",
            "result": result
        })
    except Exception as e:
        return web.json_response({"status": "error", "error": str(e)}, status=500)


def create_app():
    app = web.Application(middlewares=[cors_middleware])
    app.router.add_get("/health", health_check)
    app.router.add_get("/api/challenges", list_challenges)
    app.router.add_post("/api/challenges/verify_flag", verify_flag)
    app.router.add_get("/api/orchestrator/latest_report", get_latest_report)
    app.router.add_post("/api/orchestrator/run", run_orchestrator)

    # Challenge Routes
    app.router.add_post("/api/challenges/race/transfer", race_transfer)
    app.router.add_post("/api/challenges/race/reset", race_reset)
    app.router.add_post("/api/challenges/sqli/search", sqli_search)
    app.router.add_get("/api/challenges/idor/profile", idor_profile)
    app.router.add_get("/internal/cloud_metadata", internal_cloud_metadata)
    app.router.add_post("/api/challenges/ssrf/fetch_preview", ssrf_fetch_preview)
    app.router.add_post("/api/challenges/cmd/ping", cmd_ping)

    return app

if __name__ == "__main__":
    port = 9090
    print(f"=====================================================")
    print(f"[*] Nur-CyberSec Zafiyetli Sandbox Servisi Başlatılıyor...")
    print(f"[*] Hedef URL: http://127.0.0.1:{port}")
    print(f"[*] Aktif Senaryolar: Race Condition, SQLi, IDOR, SSRF, CmdInj")
    print(f"=====================================================")
    app = create_app()
    web.run_app(app, host="127.0.0.1", port=port)
