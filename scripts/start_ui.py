"""
Nur-CyberSec Unified Agent, Benchmark & Web UI Server (aiohttp)
Serves:
- Web Console UI (http://localhost:8080)
- Autonomous Tool-Calling Agent Stream (POST /api/agent/stream)
- System Tools Status & 1-Click Launcher (GET /api/tools/status, POST /api/tools/launch)
- Live Benchmark Runner & Results API (GET /api/benchmark/results, POST /api/benchmark/run)
"""

import argparse
import asyncio
import json
import os
import socket
import subprocess
import sys
import urllib.request
import webbrowser
from pathlib import Path
from aiohttp import web

if sys.platform == "win32":
    try:
        sys.stdout.reconfigure(encoding="utf-8", line_buffering=True)
        sys.stderr.reconfigure(encoding="utf-8", line_buffering=True)
    except Exception:
        pass

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT))

from framework.nur_agent import NurAutonomousAgent

PORT = 8080
WEB_DIR = PROJECT_ROOT / "web"
REPORTS_DIR = PROJECT_ROOT / "reports"
OLLAMA_EXE = r"C:\Users\Kadir\AppData\Local\Programs\Ollama\ollama.exe"
PYTHON_EXE = str(PROJECT_ROOT / "venv" / "Scripts" / "python.exe")

AGENT = NurAutonomousAgent()
BENCHMARK_LOCK = asyncio.Lock()


def is_ollama_running() -> bool:
    try:
        with urllib.request.urlopen("http://127.0.0.1:11434/api/tags", timeout=2) as resp:
            return resp.status == 200
    except Exception:
        return False


def ensure_ollama():
    if is_ollama_running():
        print("[OK] Ollama servisi aktif ve yanıt veriyor (127.0.0.1:11434).", flush=True)
        return
    if os.path.exists(OLLAMA_EXE):
        env = os.environ.copy()
        env["OLLAMA_FLASH_ATTENTION"] = "1"
        env["OLLAMA_KV_CACHE_TYPE"] = "q8_0"
        subprocess.Popen(
            [OLLAMA_EXE, "serve"],
            env=env,
            creationflags=subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        for _ in range(12):
            import time
            time.sleep(1)
            if is_ollama_running():
                print("[OK] Ollama servisi başarıyla başlatıldı.", flush=True)
                return


@web.middleware
async def cors_middleware(request: web.Request, handler):
    if request.method == "OPTIONS":
        resp = web.Response(status=200)
    else:
        resp = await handler(request)
    resp.headers["Access-Control-Allow-Origin"] = "*"
    resp.headers["Access-Control-Allow-Methods"] = "GET, POST, OPTIONS"
    resp.headers["Access-Control-Allow-Headers"] = "Content-Type"
    if request.path in ("/", "/index.html", "/app.js", "/style.css"):
        resp.headers["Cache-Control"] = "no-store, no-cache, must-revalidate, max-age=0"
    return resp


async def handle_index(request: web.Request):
    return web.FileResponse(WEB_DIR / "index.html")


async def handle_tools_status(request: web.Request):
    return web.json_response(AGENT.registry.get_status())


async def handle_tools_launch(request: web.Request):
    data = await request.json()
    tool = data.get("tool", "")
    url = data.get("url", "http://127.0.0.1:9090")

    if tool == "chrome":
        res = await AGENT.registry.chrome.open_gui(url)
        return web.json_response(res)
    if tool == "wireshark":
        cap = await AGENT.registry.tshark.capture(capture_filter="port 9090", duration=2, packet_count=20)
        opened = AGENT.registry.open_pcap_or_wireshark(cap.get("pcap_path"))
        return web.json_response({"capture": cap, "ui": opened})
    if tool == "nmap_quick":
        res = await AGENT.registry.nmap.quick_scan("127.0.0.1", ports="21,22,80,443,3306,5432,8080,9090,11434")
        return web.json_response(res)
    if tool == "cmd_window":
        res = await AGENT.registry.cmd.execute("nmap --version && tshark --version", open_window=True)
        return web.json_response(res)

    return web.json_response({"error": f"Bilinmeyen araç: {tool}"}, status=400)


async def handle_terminal_cmd(request: web.Request):
    data = await request.json()
    command = str(data.get("command") or "").strip()
    open_window = bool(data.get("open_window", False))
    if not command:
        return web.json_response({"error": "Komut boş olamaz."}, status=400)
    norm_cmd = AGENT._normalize_windows_cmd(command)
    res = await AGENT.registry.cmd.execute(norm_cmd, open_window=open_window)
    return web.json_response(res)


async def handle_terminal_python(request: web.Request):
    data = await request.json()
    code = str(data.get("code") or "").strip()
    if not code:
        return web.json_response({"error": "Python kodu boş olamaz."}, status=400)
    res = await AGENT.registry.code_runner.run_python(code)
    return web.json_response(res)


async def handle_agent_stream(request: web.Request):
    body = await request.json()
    messages = body.get("messages", [])
    temperature = float(body.get("temperature", 0.25))
    top_p = float(body.get("top_p", 0.85))
    num_predict = int(body.get("num_predict", 2048))

    resp = web.StreamResponse(
        status=200,
        reason="OK",
        headers={
            "Content-Type": "application/x-ndjson; charset=utf-8",
            "Cache-Control": "no-cache",
            "Connection": "keep-alive",
        },
    )
    await resp.prepare(request)

    try:
        async for event in AGENT.stream_turn(
            messages=messages,
            temperature=temperature,
            top_p=top_p,
            num_predict=num_predict,
        ):
            line = json.dumps(event, ensure_ascii=False) + "\n"
            await resp.write(line.encode("utf-8"))
    except (ConnectionResetError, asyncio.CancelledError):
        pass
    except Exception as e:
        err_line = json.dumps({"type": "error", "message": str(e)}, ensure_ascii=False) + "\n"
        await resp.write(err_line.encode("utf-8"))

    try:
        await resp.write_eof()
    except Exception:
        pass
    return resp


async def handle_benchmark_results(request: web.Request):
    json_path = REPORTS_DIR / "benchmark_results.json"
    if not json_path.exists():
        return web.json_response({"exists": False})
    data = json.loads(json_path.read_text(encoding="utf-8"))
    data["exists"] = True
    return web.json_response(data)


async def handle_benchmark_run(request: web.Request):
    if BENCHMARK_LOCK.locked():
        return web.json_response({"error": "Benchmark şu anda zaten çalışıyor."}, status=409)

    body = await request.json()
    mode = body.get("mode", "quick")
    cmd = [PYTHON_EXE, str(PROJECT_ROOT / "benchmark" / "run_benchmark.py")]
    if mode == "quick":
        cmd.append("--quick")
    else:
        cmd.extend(["--scenarios", "10"])

    async with BENCHMARK_LOCK:
        proc = await asyncio.create_subprocess_exec(
            *cmd,
            cwd=str(PROJECT_ROOT),
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
            creationflags=subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0,
        )
        stdout, stderr = await proc.communicate()
        if proc.returncode != 0:
            return web.json_response(
                {"error": stderr.decode("utf-8", errors="ignore")[-1000:]}, status=500
            )
        out_file = "benchmark_quick_results.json" if mode == "quick" else "benchmark_results.json"
        json_path = REPORTS_DIR / out_file
        data = json.loads(json_path.read_text(encoding="utf-8"))
        data["exists"] = True
        return web.json_response(data)


def find_available_port(start_port: int) -> int:
    port = start_port
    while port < start_port + 50:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            if s.connect_ex(("127.0.0.1", port)) != 0:
                return port
        port += 1
    return start_port


def create_app() -> web.Application:
    app = web.Application(middlewares=[cors_middleware])
    app.router.add_get("/", handle_index)
    app.router.add_get("/api/tools/status", handle_tools_status)
    app.router.add_post("/api/tools/launch", handle_tools_launch)
    app.router.add_post("/api/terminal/cmd", handle_terminal_cmd)
    app.router.add_post("/api/terminal/python", handle_terminal_python)
    app.router.add_post("/api/agent/stream", handle_agent_stream)
    app.router.add_get("/api/benchmark/results", handle_benchmark_results)
    app.router.add_post("/api/benchmark/run", handle_benchmark_run)
    app.router.add_static("/", path=str(WEB_DIR), show_index=False)

    async def _cleanup(app):
        await AGENT.close()

    app.on_cleanup.append(_cleanup)
    return app


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--no-browser", action="store_true", help="Tarayıcı sekmesini otomatik açma")
    parser.add_argument("--port", type=int, default=PORT)
    args = parser.parse_args()

    ensure_ollama()
    port = find_available_port(args.port)
    url = f"http://localhost:{port}"

    print("\n=======================================================")
    print(" [OK] Nur v0.1 (DeepSeek-R1-14B Reasoning) Konsolu Başlatıldı!")
    print(f" [*] URL   : {url}")
    print(" [*] Model : nur:0.1 / nur:latest (Nur v0.1 Reasoning + Flash-Attn Q8_0)")
    print(" [*] Araçlar: SAST + CMD + Python + Chrome + Wireshark + Nmap + OSV")
    print("=======================================================\n", flush=True)

    if not args.no_browser:
        webbrowser.open(url)

    web.run_app(create_app(), host="127.0.0.1", port=port, print=None)


if __name__ == "__main__":
    main()
