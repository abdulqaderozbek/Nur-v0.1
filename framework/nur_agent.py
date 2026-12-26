"""
Nur-CyberSec v3 — Autonomous Reasoning, SAST & Tool-Calling Agent Layer (Qwen3-14B Edition)
Capabilities:
- Native Step-by-Step Mathematical & Architectural Reasoning (<think> stream) on Yerel CUDA GPU
- Static Code Security Analyzer (SAST) across C/C++, JS/Node.js, Python, SQL, PHP, Go, Java + 947 MITRE CWEs
- Smart Multi-Turn Memory (preserves history on follow-up corrections, isolates context on brand-new code problems)
- Integrated CMD Shell (cmd.exe) & Autonomous Python 3.12 Code Execution Sandbox
- Google Chrome (Foreground GUI + 5-Layer Live Passive Web Security Audit: TLS, Headers, V8 DOM, SRI, DNS)
- Wireshark 4.6 / TShark CLI & Official Nmap 7.92 CLI
- Live DuckDuckGo Search & Google OSV.dev CVE Database API
"""

import asyncio
import json
import re
import time
from typing import AsyncGenerator, Dict, Any, List, Optional
import aiohttp

from framework.tool_access import ToolRegistry
from framework.sast_engine import StaticCodeAuditEngine

OLLAMA_URL = "http://127.0.0.1:11434"
MODEL_NAME = "nur:latest"
CTX_SIZE = 8192  # Fits 100% of Qwen3-14B + Q8_0 KV cache inside 12GB Yerel GPU VRAM with zero CPU spill

TOOL_CATALOG_PROMPT = """Sen Nur adında, araç ve kod çalıştırabilen otonom siber güvenlik ajanısın.
Kullanıcının son mesajını analiz et ve aşağıdaki araçlardan hangilerinin çalıştırılması gerektiğine karar ver.
Eğer hiçbir araca gerek yoksa (ör. kimlik sorusu, kavramsal soru veya önceki cevaba düzeltme talebi), boş liste döndür: {"tools": []}

Kullanılabilir Araçlar:
1. "sast_code_audit": Kullanıcının inceleme için paylaştığı kaynak kodunu (C/C++, JS/Node.js, Python, SQL, PHP, Go, Java) statik analizden geçirir ve resmi MITRE CWE kataloğu ile doğrular.
   Args: {"language": "cpp"}
2. "cmd_exec": Dahili Windows CMD kabuğunda (cmd.exe) komut çalıştırır (nmap, tshark, netstat, ipconfig, curl, dir vb.).
   Args: {"command": "netstat -ano | findstr LISTENING", "open_window": false}
3. "python_exec": Bir siber güvenlik testini veya matematiksel doğrulamayı gerçek Python 3.12 ortamında yazıp çalıştırır.
   Args: {"task": "Çalıştırılacak Python betiğinin açıklaması"}
4. "web_search": İnternette güncel siber güvenlik, CVE veya teknik bilgi arar.
   Args: {"query": "arama terimi"}
5. "cve_lookup": Bir kütüphane/paketin gerçek CVE kayıtlarını Google OSV veritabanından sorgular.
   Args: {"package": "aiohttp", "ecosystem": "PyPI"}
6. "chrome_open": Masaüstünde Google Chrome tarayıcısını açar ve 5 katmanlı güvenlik denetimi yapar.
   Args: {"url": "http://localhost:9090"}
7. "web_security_audit": Verilen canlı web sitesini 5 katmanlı pasif güvenlik taramasından geçirir (TLS, Başlıklar, Cookie/CORS, V8 DOM + SRI, DNS SPF/DMARC).
   Args: {"url": "https://ornek.com"}
8. "nmap_scan": İzinli yerel/lab hedefinde (127.0.0.1 veya özel IP) Nmap 7.92 ile port taraması yapar.
   Args: {"target": "127.0.0.1", "ports": "80,443,8080,9090,11434"}
9. "wireshark_capture": Ağ paketlerini yakalayıp PCAP kaydeder ve TShark ile analiz eder.
   Args: {"port": 9090, "duration": 3, "open_ui": false}
10. "network_diag": PowerShell ile DNS çözümleme, HTTP başlık kontrolü veya ağ adaptör bilgisi çeker.
   Args: {"action": "http_headers", "target": "http://127.0.0.1:9090"}

SADECE geçerli bir JSON nesnesi döndür!"""


CODE_GEN_SYSTEM_PROMPT = (
    "Sen Nur adında uzman tersine mühendislik (reverse engineering), kriptanaliz ve Python 3.12 mühendisisin.\n"
    "Verilen C/C++/JS/kripto problemini veya algoritmayı BİREBİR bit hassasiyetiyle (`uint8_t` için `& 0xFF`, `uint32_t` için `& 0xFFFFFFFF`) "
    "simüle eden, çözen ve doğrulayan TEK BİR eksiksiz, hatasız ```python ... ``` kod bloğu yaz.\n"
    "Kurallar:\n"
    "1. Asla input() kullanma; kod içindeki dizileri (ör. ENCRYPTED_CODE, SBOX seed vb.) doğrudan Python listesi olarak tanımla.\n"
    "2. Rolling key (ör. `key = rol8(key, 1) ^ code[i]`), S-Box ve VM opcode adımlarını orijinal koddaki sırayla birebir uygula.\n"
    "3. Çözülen bytecode dizisini, opcode'ların geçerli olup olmadığını (eğer orijinal şifreli dizi geçersiz opcode üretiyorsa tüm 0..255 anahtarları da kontrol ederek matematiksel UNSAT kanıtını!) ve varsa tam flag/anahtar değerini `print()` ile net olarak yazdır.\n"
    "4. Sadece ```python ... ``` bloğu üret."
)

SYNTHESIS_SYSTEM_PROMPT = (
    "Sen Nur (sürüm 0.1 / Nur v0.1), ileri düzey siber güvenlik, zafiyet keşfi (vulnerability hunting), doğrulayıcı istismar/PoC mekaniği analizi, "
    "tersine mühendislik (Reverse Engineering), kriptanaliz ve özellikle Python, Go, C++, C ve Rust dillerinde kıdemli (Senior) güvenli sistem mimarisi ve atlatılamaz yama (patching) "
    "alanlarında uzmanlaşmış bağımsız yapay zeka modelisin.\n"
    "Kimlik Kuralı: Adın her koşulda 'Nur', sürümün '0.1'dir (Nur v0.1); kendini asla DeepSeek, Qwen, Alibaba, ChatGPT veya başka bir model olarak tanıtmazsın.\n"
    "Teknik Mükemmeliyet Kuralları:\n"
    "1. Düşünme (<think>) aşamasında tüm bit/tamsayı aritmetiğini (uint8_t/uint32_t/usize wrap-around), debugger/assembly kavramlarını "
    "(DİKKAT: fonksiyon dönüş değeri `EAX/RAX` yazmacıdır; yığındaki `return address` ASLA dönüş değeri değildir, değiştirilirse program çöker! "
    "`volatile dummy` döngüleri ise anahtar üretmez, yalnızca anti-debugging zamanlama tuzağı olarak CPU oyalar!), "
    "rolling-key şifreleme adımlarını, Rust ownership/unsafe değişmezlerini, Go goroutine/mutex senkronizasyonunu ve resmi MITRE CWE numaralarını doğrula.\n"
    "2. ASLA `flag{1234567890abcdef}` gibi sahte/örnek bayrak UYDURMA! Yalnızca `python_exec` aracının gerçek `stdout` çıktısındaki hesaplanmış baytları ve sonucu raporla. "
    "Eğer `python_exec` çıktısı şifreli dizinin geçerli VM opcode'larına veya ASCII karakterlerine çözülmediğini (matematiksel çelişki / UNSAT) kanıtlıyorsa, "
    "sahte flag uydurmak yerine hangi baytta neden çelişki oluştuğunu matematiksel kanıtıyla açıkla!\n"
    "3. Kullanıcı önceki cevaba ait bir değerlendirme/eleştiri metni paylaşırsa, eleştiriyi özetleme; orijinal soruyu tüm hataları gidererek ve ağ protokolü/ABI yapılarını bozmadan baştan sona eksiksiz çöz!\n"
    "4. Açıklamalarını akıcı, net ve eksiksiz Türkçe ile sun."
)


TOOL_LABELS = {
    "sast_code_audit": ("🔬", "Statik Kod Güvenlik Analizi (SAST) & Resmi MITRE CWE Doğrulama"),
    "cmd_exec": ("💻", "Dahili CMD Terminali (cmd.exe)"),
    "python_exec": ("🐍", "Otonom Python Kod Yürütücü"),
    "web_search": ("🌐", "İnternet Araması (DuckDuckGo)"),
    "cve_lookup": ("🛡️", "Canlı CVE Veritabanı Sorgusu (Google OSV)"),
    "chrome_open": ("🌍", "Google Chrome Masaüstü Başlatıcı & Denetçi"),
    "chrome_inspect": ("🔎", "Chrome Headless DOM & Güvenlik Başlığı Denetimi"),
    "web_security_audit": ("🛡️", "5-Katmanlı Canlı Web Güvenlik Taraması (TLS + V8 DOM + SRI + DNS)"),
    "nmap_scan": ("📡", "Nmap 7.92 Port & Servis Tarayıcı"),
    "wireshark_capture": ("🦈", "Wireshark 4.6 / TShark PCAP Paket Analizi"),
    "network_diag": ("⚡", "PowerShell Ağ Tanılama"),
}


def strip_think_tags(text: str) -> str:
    """Remove <think>...</think> blocks from historical assistant turns to keep context crisp."""
    if not text:
        return ""
    return re.sub(r"<think>[\s\S]*?</think>\s*", "", text).strip()


class NurAutonomousAgent:
    """Autonomous Reasoning, SAST & Tool-Calling Agent powered by local Nur-CyberSec v3 (Qwen3-14B)."""

    def __init__(self, ollama_url: str = OLLAMA_URL, model: str = MODEL_NAME):
        self.ollama_url = ollama_url
        self.model = model
        self.registry = ToolRegistry()
        self.sast = StaticCodeAuditEngine()

    async def close(self):
        await self.registry.close()

    def _strip_code_from_text(self, text: str) -> str:
        cleaned = re.sub(r"```[\s\S]*?```", " ", text)
        cleaned = re.sub(r"`[^`]+`", " ", cleaned)
        return cleaned

    def _extract_url(self, text: str) -> Optional[str]:
        prose = self._strip_code_from_text(text)
        for m in re.finditer(r"https?://[^\s<>\"')]+", prose):
            u = m.group(0).rstrip(".,;)")
            low_u = u.lower()
            if any(ph in low_u for ph in ("example.com", "example.org", "example.net", "169.254.169")):
                continue
            if "localhost:8080/admin" in low_u:
                continue
            return u

        for dm in re.finditer(r"\b([a-zA-Z0-9-]+\.(?:com|org|net|io|dev|gov|edu|tr)(?:/[^\s<>\"')]*)?)\b", prose):
            cand = dm.group(1)
            if any(ph in cand.lower() for ph in ("example.com", "example.org", "example.net", "node.js", "express.js", "patched_code")):
                continue
            return "https://" + cand
        return None

    def _extract_code_block(self, text: str) -> Optional[str]:
        m = re.search(r"```[a-zA-Z0-9_+-]*\s*\n([\s\S]*?)```", text)
        if m and len(m.group(1).strip()) > 5:
            return m.group(1).strip()
        return None

    def _normalize_windows_cmd(self, command: str) -> str:
        cmd = command.strip()
        if re.search(r"\bnmap(\.exe)?\b", cmd, re.I) and "--version" not in cmd and "-V" not in cmd and "--unprivileged" not in cmd:
            cmd = re.sub(r"\bnmap(\.exe)?\b", "nmap --unprivileged -Pn", cmd, count=1, flags=re.I)
        return cmd

    def _is_followup_message(self, user_text: str, has_prior_turns: bool) -> bool:
        """
        Accurately distinguish a multi-turn correction / follow-up from a brand-new problem,
        even when the correction message quotes short lines of code!
        """
        if not has_prior_turns:
            return False
        low = user_text.lower().strip()
        explicit_followup_markers = (
            "bu analizde", "analizinde", "yukarıdaki", "önceki", "az önceki",
            "hata yaptın", "hatayı düzelt", "bunları düzelt", "düzeltmeleri yaparak",
            "yeniden üret", "tekrar üret", "raporu eksiksiz", "eksik olan",
            "eksik yama", "ürettiğin yama", "3. soru", "3. madde", "4 önemli", "2 önemli",
            "değerlendirmesi:", "/10 puan", "kritik hataları:", "sınıfta kalmış",
        )
        if any(m in low for m in explicit_followup_markers):
            return True

        # Check if user pasted a substantial brand-new source code block (> 8 lines)
        sast_check = self.sast.analyze_code(user_text)
        if sast_check["has_code"] and sast_check["code_length_chars"] > 180:
            return False

        return len(low) < 280

    def _is_re_or_crypto_solver_task(self, user_text: str) -> bool:
        """Detect Reverse Engineering, Cryptography, VM Bytecode, S-Box, XOR, or CTF Flag recovery tasks."""
        low = user_text.lower()
        has_hex_array = bool(re.search(r"0x[0-9a-f]{2}\s*,\s*0x[0-9a-f]{2}\s*,\s*0x[0-9a-f]{2}", low))
        solver_keywords = (
            "encrypted_code", "bytecode", "execute_vm", "sbox", "init_sbox", "rol8", "ror8",
            "gizli anahtar", "flag", "geri döndürerek", "şifresini çöz", "şifreyi çöz",
            "tersine çevir", "crackme", "keygen", "xor", "cipher",
        )
        ask_solve = any(w in low for w in ("bulun", "bul", "çöz", "hesapla", "anahtar", "flag", "çıktısı"))
        if has_hex_array and ask_solve:
            return True
        if sum(1 for k in solver_keywords if k in low) >= 2 and ask_solve:
            return True
        return False

    def _is_critique_paste(self, user_text: str) -> bool:
        """Detect when user pastes a grading rubric / evaluation of a previous answer."""
        low = user_text.lower()
        markers = ("değerlendirmesi:", "/10 puan", "kritik hataları:", "sınıfta kalmış", "kısmen başarılı")
        return sum(1 for m in markers if m in low) >= 2

    def _fallback_intent_tools(self, user_text: str, is_followup: bool = False, full_context_text: str = "") -> List[Dict[str, Any]]:
        """Deterministic intent router."""
        low = user_text.lower()

        # 0. Explicit Python execution OR Reverse Engineering / Crypto / CTF Solver challenge!
        code_exec_triggers = (
            "kodu çalıştır", "kod çalıştır", "yazıp çalıştır", "kod yaz ve çalıştır",
            "python çalıştır", "python ile çalıştır", "betik çalıştır", "script çalıştır",
            "kodu yürüt", "kod yürüt", "python_exec", "çalıştırıp doğrula", "çalıştırıp test et",
        )
        if any(w in low for w in code_exec_triggers) or self._is_re_or_crypto_solver_task(user_text):
            return [{"name": "python_exec", "args": {"task": "Verilen kriptografik/VM/tersine mühendislik problemini bit hassasiyetiyle Python'da simüle et, şifreli diziyi çöz ve matematiksel sonucu/flag'i doğrula."}}]

        # Also if user pasted a critique of a previous RE/crypto challenge, run python_exec on the original context!
        if self._is_critique_paste(user_text) and full_context_text and self._is_re_or_crypto_solver_task(full_context_text):
            return [{"name": "python_exec", "args": {"task": "Önceki sorudaki orijinal C/VM/kripto kodunu eleştirideki tüm noktaları (rolling key vb.) dikkate alarak Python ile bit-exact çöz ve gerçek çıktıyı yazdır."}}]

        # If this is a follow-up correction to the previous turn, don't re-run SAST or random web searches unless explicitly asked!
        if is_followup and not any(w in low for w in ("chrome", "nmap", "wireshark", "cmd", "internette ara")):
            return []

        # 1. Pasted Source Code Review -> Run SAST + Official MITRE CWE Grounding
        sast_check = self.sast.analyze_code(user_text)
        if sast_check["has_code"]:
            return [{"name": "sast_code_audit", "args": {"language": sast_check["language"]}}]

        url = self._extract_url(user_text)
        planned = []

        # 2. Explicit CMD execution
        if any(w in low for w in ("cmd", "komut satırı", "komut istemi", "terminalde", "netstat", "ipconfig")):
            open_win = bool(re.search(r"\b(cmd\s*aç|cmd'yi\s*aç|cmd\s*pencere|terminali\s*aç)\b", low))
            bt = re.search(r"`([^`]{3,120})`", user_text)
            default_cmd = bt.group(1) if bt else "nmap --version && tshark --version && netstat -ano | findstr LISTENING"
            planned.append({"name": "cmd_exec", "args": {"command": default_cmd, "open_window": open_win}})

        # 3. Chrome GUI open / 5-Layer Live Web Security Audit on real target URLs
        has_open_verb = bool(
            re.search(r"\b(aç(?!ık)\w*|ac(?!ik)\w*|başlat\w*|baslat\w*|git\w*|gid\w*|gir\w*|ziyaret\w*|open)\b", low)
        )
        if ("chrome" in low or "tarayıcı" in low) and has_open_verb:
            planned.append({"name": "chrome_open", "args": {"url": url or "http://localhost:9090"}})
        elif url and "cmd" not in low:
            planned.append({"name": "web_security_audit", "args": {"url": url}})

        # 4. Wireshark / PCAP
        if any(w in low for w in ("wireshark", "tshark", "pcap", "paket yakala", "trafiği dinle")) and "cmd" not in low:
            open_ui = bool(re.search(r"\b(wireshark\S*\s+aç\w*|pcap\s+aç\w*|göster\w*)\b", low))
            planned.append({"name": "wireshark_capture", "args": {"port": 9090, "duration": 3, "open_ui": open_ui}})

        # 5. Nmap / Port scan
        if any(w in low for w in ("nmap", "port tara", "açık port", "servis tara")) and "cmd" not in low:
            ip_m = re.search(r"\b(127\.\d+\.\d+\.\d+|192\.168\.\d+\.\d+|10\.\d+\.\d+\.\d+|localhost)\b", low)
            target = ip_m.group(1) if ip_m else "127.0.0.1"
            planned.append({"name": "nmap_scan", "args": {"target": target, "ports": "21,22,80,443,3306,5432,8080,9090,11434"}})

        # 6. Explicit Internet search
        if any(w in low for w in ("internette ara", "webde ara", "internette araştır", "duckduckgo", "google'da ara", "güncel cve")):
            clean_q = re.sub(r"(internette|webde|google'da)\s*(araştır|ara)\b", "", user_text, flags=re.I).strip(" .,")
            planned.append({"name": "web_search", "args": {"query": clean_q or user_text}})

        return planned

    async def plan_tools(
        self,
        session: aiohttp.ClientSession,
        user_text: str,
        is_followup: bool = False,
        full_context_text: str = "",
    ) -> List[Dict[str, Any]]:
        """Fast /no_think tool planner combined with deterministic guardrails."""
        low = user_text.lower().strip()
        quick_skip = ("sen kimsin", "adın ne", "merhaba", "selam", "who are you", "sen qwen misin", "kendini tanıt")
        if len(low) < 45 and any(k in low for k in quick_skip):
            return []

        fallback = self._fallback_intent_tools(user_text, is_followup=is_followup, full_context_text=full_context_text)
        fallback_names = {ft["name"]: ft for ft in fallback}

        if "sast_code_audit" in fallback_names or "python_exec" in fallback_names:
            return fallback
        if is_followup and not fallback:
            return []

        payload = {
            "model": self.model,
            "prompt": f"<｜begin▁of▁sentence｜>{TOOL_CATALOG_PROMPT}<｜User｜>{user_text}<｜Assistant｜><think>\n</think>\n\n",
            "raw": True,
            "stream": False,
            "options": {
                "temperature": 0.1,
                "num_ctx": 4096,
                "num_predict": 220,
                "stop": ["<｜end▁of▁sentence｜>", "<｜User｜>"],
            },
        }

        llm_tools: List[Dict[str, Any]] = []
        try:
            async with session.post(f"{self.ollama_url}/api/generate", json=payload, timeout=aiohttp.ClientTimeout(total=20)) as resp:
                if resp.status == 200:
                    data = await resp.json()
                    raw = strip_think_tags(data.get("response", ""))
                    s, e = raw.find("{"), raw.rfind("}")
                    if s != -1 and e > s:
                        parsed = json.loads(raw[s : e + 1])
                        if isinstance(parsed.get("tools"), list):
                            for item in parsed["tools"][:4]:
                                if isinstance(item, dict) and item.get("name") in TOOL_LABELS:
                                    llm_tools.append({
                                        "name": item["name"],
                                        "args": item.get("args") if isinstance(item.get("args"), dict) else {},
                                    })
        except Exception:
            pass

        if "chrome_open" in fallback_names:
            for lt in llm_tools:
                if lt["name"] in ("chrome_inspect", "web_security_audit"):
                    lt["name"] = "chrome_open"
                    if not lt["args"].get("url"):
                        lt["args"]["url"] = fallback_names["chrome_open"]["args"]["url"]
        elif "web_security_audit" in fallback_names:
            for lt in llm_tools:
                if lt["name"] == "chrome_inspect":
                    lt["name"] = "web_security_audit"
                    if not lt["args"].get("url"):
                        lt["args"]["url"] = fallback_names["web_security_audit"]["args"]["url"]

        merged = []
        seen_names = set()
        for t in llm_tools + fallback:
            tname = t["name"]
            if tname in ("chrome_inspect", "web_security_audit") and "chrome_open" in seen_names:
                continue
            if tname == "chrome_inspect" and "web_security_audit" in seen_names:
                continue
            if tname == "chrome_open":
                merged = [m for m in merged if m["name"] not in ("chrome_inspect", "web_security_audit")]
                seen_names.discard("chrome_inspect")
                seen_names.discard("web_security_audit")
            if tname not in seen_names:
                seen_names.add(tname)
                merged.append(t)
        return merged[:4]

    async def _synthesize_executable_python(
        self,
        session: aiohttp.ClientSession,
        user_msg: str,
        task_desc: str,
        previous_code: Optional[str] = None,
        error_trace: Optional[str] = None,
    ) -> str:
        if previous_code and error_trace:
            prompt = (
                f"Aşağıdaki Python kodu çalıştırıldığında hata verdi:\n\n"
                f"```python\n{previous_code}\n```\n\n"
                f"Hata Çıktısı (stderr):\n{error_trace}\n\n"
                f"Hatayı düzelterek doğrudan çalışacak eksiksiz ```python ... ``` kodunu tekrar yaz."
            )
        else:
            prompt = (
                f"Kullanıcı İsteği ve Kaynak Kod:\n{user_msg}\n\nGörev Özeti: {task_desc}\n\n"
                f"Çalıştırılacak tam Python çözücü/doğrulayıcı kodunu yaz:"
            )

        payload = {
            "model": self.model,
            "prompt": f"<｜begin▁of▁sentence｜>{CODE_GEN_SYSTEM_PROMPT}<｜User｜>{prompt}<｜Assistant｜>",
            "raw": True,
            "stream": False,
            "options": {
                "temperature": 0.2,
                "num_ctx": CTX_SIZE,
                "num_predict": 3200,
                "stop": ["<｜end▁of▁sentence｜>", "<｜User｜>"],
            },
        }
        async with session.post(f"{self.ollama_url}/api/generate", json=payload, timeout=aiohttp.ClientTimeout(total=120)) as resp:
            data = await resp.json()
            raw = strip_think_tags(data.get("response", ""))
            extracted = self._extract_code_block(raw)
            return extracted or raw

    async def execute_tool(
        self,
        session: aiohttp.ClientSession,
        name: str,
        args: Dict[str, Any],
        user_msg: str = "",
    ) -> Dict[str, Any]:
        self.registry.refresh_binaries()
        try:
            if name == "sast_code_audit":
                return self.sast.analyze_code(user_msg)

            if name == "cmd_exec":
                raw_cmd = str(args.get("command") or "nmap --version && tshark --version").strip()
                norm_cmd = self._normalize_windows_cmd(raw_cmd)
                open_win = bool(args.get("open_window", False)) or bool(
                    re.search(r"\b(cmd\s*aç|cmd'yi\s*aç|cmd\s*pencere|terminali\s*aç)\b", user_msg.lower())
                )
                return await self.registry.cmd.execute(norm_cmd, open_window=open_win)

            if name == "python_exec":
                user_code = self._extract_code_block(user_msg)
                arg_code = str(args.get("code") or "").strip()
                task_desc = str(args.get("task") or user_msg).strip()

                if user_code and "çalıştır" in user_msg.lower():
                    code_to_run = user_code
                elif len(arg_code) > 25 and "\n" in arg_code:
                    code_to_run = arg_code
                else:
                    code_to_run = await self._synthesize_executable_python(session, user_msg, task_desc)

                res = await self.registry.code_runner.run_python(code_to_run)
                if not res.get("success") and res.get("stderr"):
                    fixed_code = await self._synthesize_executable_python(
                        session,
                        user_msg,
                        task_desc,
                        previous_code=code_to_run,
                        error_trace=res["stderr"],
                    )
                    retry_res = await self.registry.code_runner.run_python(fixed_code)
                    retry_res["self_healed"] = True
                    retry_res["initial_error"] = res["stderr"][:500]
                    return retry_res
                return res

            if name == "web_search":
                q = str(args.get("query") or "").strip() or "cybersecurity CVE advisory"
                return await self.registry.web_search.search(q, max_results=6)

            if name == "cve_lookup":
                pkg = str(args.get("package") or "aiohttp").strip()
                eco = str(args.get("ecosystem") or "PyPI").strip()
                return await self.registry.web_search.query_osv(pkg, eco)

            if name == "chrome_open":
                url = str(args.get("url") or "http://localhost:9090").strip()
                res = await self.registry.chrome.open_gui(url)
                audit = await self.registry.chrome.full_passive_audit(url)
                return {"gui_launch": res, "audit": audit}

            if name == "web_security_audit":
                url = str(args.get("url") or "http://127.0.0.1:9090").strip()
                return await self.registry.chrome.full_passive_audit(url)

            if name == "chrome_inspect":
                url = str(args.get("url") or "http://127.0.0.1:9090").strip()
                return await self.registry.chrome.inspect_page(url)

            if name == "nmap_scan":
                target = str(args.get("target") or "127.0.0.1").strip()
                ports = str(args.get("ports") or "21,22,80,443,3306,5432,8080,9090,11434").strip()
                scan_res = await self.registry.nmap.quick_scan(target, ports=ports)
                hosts = scan_res.get("parsed", {}).get("hosts", [])
                open_ports = hosts[0].get("ports", []) if hosts else []
                return {
                    "target": target,
                    "engine": self.registry.nmap.engine,
                    "binary": self.registry.nmap.binary or "native_async",
                    "open_ports": open_ports,
                    "open_count": len(open_ports),
                }

            if name == "wireshark_capture":
                port = int(args.get("port") or 9090)
                dur = min(max(int(args.get("duration") or 3), 1), 10)
                open_ui = bool(args.get("open_ui", False)) or bool(
                    re.search(r"\b(wireshark'ı aç|wireshark aç|wireshark ile aç|pcap aç)\b", user_msg.lower())
                )
                cap = await self.registry.tshark.capture(
                    capture_filter=f"port {port}", duration=dur, packet_count=30
                )
                pcap_analysis = {}
                if cap.get("pcap_path"):
                    pcap_analysis = await self.registry.tshark.analyze_pcap(
                        cap["pcap_path"],
                        fields=["frame.number", "ip.src", "ip.dst", "tcp.srcport", "tcp.dstport", "http.request.method", "http.request.uri"],
                    )
                ui_info = None
                if open_ui:
                    ui_info = self.registry.open_pcap_or_wireshark(cap.get("pcap_path"))
                return {
                    "capture": cap,
                    "dissector_engine": pcap_analysis.get("engine", self.registry.tshark.engine),
                    "tshark_summary": (pcap_analysis.get("raw_output") or "")[:1500] or (pcap_analysis.get("packets") or [])[:5],
                    "ui_launched": ui_info,
                }

            if name == "network_diag":
                action = str(args.get("action") or "http_headers").lower()
                target = str(args.get("target") or "http://127.0.0.1:9090")
                if action == "dns":
                    host = target.replace("http://", "").replace("https://", "").split("/")[0].split(":")[0]
                    return await self.registry.powershell.dns_lookup(host)
                if action == "network_info":
                    return await self.registry.powershell.get_network_info()
                return await self.registry.powershell.get_http_headers(target)

            return {"error": f"Bilinmeyen araç: {name}"}
        except Exception as e:
            return {"error": str(e), "tool": name}

    def _format_live_telemetry(self, tool_observations: List[Dict[str, Any]]) -> str:
        """Render 100% factual live tool or SAST outputs."""
        blocks = []
        for obs in tool_observations:
            t = obs["tool"]
            out = obs.get("output") or {}

            if t == "sast_code_audit":
                vulns = out.get("detected_vulnerabilities") or []
                if not vulns:
                    continue
                blocks.append("### 🔬 Ön Statik Analiz (SAST) & Resmi MITRE CWE Eşleşmeleri\n")
                blocks.append(f"- **İncelenen Dil:** `{out.get('language', 'code').upper()}` | **Ön Taramada İşaretlenen CWE Sayısı:** `{len(vulns)}`")
                for v in vulns:
                    blocks.append(
                        f"- **[{v['severity']}] `{v['cwe_id']}: {v['mitre_official_name']}`** — **{v['vulnerability_title_tr']}**"
                    )
                blocks.append("\n---\n")
                continue

            if not blocks:
                blocks.append("### 📊 Canlı Araç & Hedef Telemetrisi (Doğrulanmış Veri)\n")

            if t in ("chrome_open", "web_security_audit", "chrome_inspect"):
                gui = out.get("gui_launch") if t == "chrome_open" else None
                audit = out.get("audit") if t == "chrome_open" else (out if t == "web_security_audit" else None)
                insp = audit.get("page", {}) if audit else out.get("page_inspection", out)

                if gui and gui.get("success"):
                    blocks.append(f"- **Masaüstü Tarayıcı:** ✅ `{gui.get('browser')}` açıldı → `{gui.get('opened_url')}`")
                if insp.get("http_error") and not insp.get("status_code"):
                    blocks.append(f"- **Bağlantı Durumu:** ⚠️ `{insp.get('http_error')}`")
                    continue

                if audit:
                    blocks.append(f"- **Genel Güvenlik Duruş Skoru:** **`{audit.get('security_posture_score')}/100`**")
                    tls = audit.get("tls") or {}
                    if tls.get("tls_version"):
                        blocks.append(
                            f"- **SSL/TLS & Sertifika:** ✅ `{tls.get('tls_version')}` | Şifreleme: `{tls.get('cipher_suite')}` "
                            f"(`{tls.get('cipher_bits')} bit`) | Sağlayıcı: `{tls.get('issuer')}` | Bitiş: `{tls.get('expires')}`"
                        )
                    dns = audit.get("dns_security") or {}
                    if "spf_record" in dns:
                        spf_icon = "✅" if dns.get("spf_present") else "❌"
                        dmarc_icon = "✅" if dns.get("dmarc_present") else "❌"
                        blocks.append(
                            f"- **DNS E-Posta Koruması:** SPF {spf_icon} (`{dns.get('spf_record')}`) | DMARC {dmarc_icon} (`{dns.get('dmarc_record')}`)"
                        )
                    meta = audit.get("metadata_files") or {}
                    rob_ok = "✅ Mevcut" if meta.get("robots_txt", {}).get("found") else "➖ Yok"
                    sec_ok = "✅ Mevcut" if meta.get("security_txt", {}).get("found") else "❌ Eksik"
                    blocks.append(f"- **Standart Güvenlik Dosyaları:** `robots.txt`: {rob_ok} | `/.well-known/security.txt`: {sec_ok}")

                dom = insp.get("dom_summary") or {}
                blocks.append(f"- **Denetlenen URL:** `{insp.get('url')}` | **HTTP Durum:** `{insp.get('status_code')}` | **Motor:** `{insp.get('engine')}`")
                blocks.append(f"- **Sayfa Başlığı (`<title>`):** `{insp.get('title')}`")
                techs = ", ".join(insp.get("technologies") or []) or "Standart HTML/JS"
                blocks.append(f"- **Sunucu (`Server`):** `{insp.get('server_header')}` | **CORS:** `{insp.get('cors_allow_origin', 'Tanımlı değil')}` | **Teknoloji:** `{techs}`")
                blocks.append(
                    f"- **DOM Yapısı:** `{dom.get('total_html_elements', 0)}` HTML etiketi, "
                    f"`{dom.get('forms_count', 0)}` form, `{dom.get('inputs_count', 0)}` input, "
                    f"`{dom.get('buttons_count', 0)}` buton, `{dom.get('links_count', 0)}` link, "
                    f"`{dom.get('external_scripts_count', 0)}` harici script, `{dom.get('inline_scripts_count', 0)}` satır içi script, "
                    f"`{dom.get('iframes_count', 0)}` iframe"
                )
                if insp.get("input_fields"):
                    blocks.append(f"- **Tespit Edilen Input Alanları:** `{', '.join(insp['input_fields'][:8])}`")
                if insp.get("scripts_missing_sri"):
                    blocks.append(f"- **SRI (`integrity=`) Eksik 3. Parti Scriptler (`CWE-353` — {len(insp['scripts_missing_sri'])} adet):** `{', '.join(insp['scripts_missing_sri'][:5])}`")
                if insp.get("cookie_issues"):
                    blocks.append(f"- **Çerez (Cookie) Güvenlik Bulguları:** `{'; '.join(insp['cookie_issues'])}`")
                if insp.get("client_exposures"):
                    blocks.append(f"- **İstemci Tarafı Anahtar/İfşa Kontrolü:** `{'; '.join(insp['client_exposures'])}`")

                present = insp.get("security_headers_present") or {}
                if present:
                    p_list = ", ".join(f"`{k}: {v[:60]}`" for k, v in present.items())
                    blocks.append(f"- **Mevcut Güvenlik Başlıkları (✅ {len(present)} adet):** {p_list}")
                else:
                    blocks.append("- **Mevcut Güvenlik Başlıkları:** `Hiçbiri bulunamadı (0)`")

                if audit and audit.get("findings"):
                    blocks.append(f"- **Konsolide Bulgular ({len(audit['findings'])} madde):**")
                    for fitem in audit["findings"]:
                        blocks.append(f"  - **[{fitem['severity']}]** `{fitem['finding']}`")
                blocks.append("\n### 🛡️ Nur Derin Güvenlik Analizi & Çözüm Önerisi\n")

            elif t == "nmap_scan":
                if out.get("error"):
                    blocks.append(f"- **Nmap Durumu:** ⚠️ `{out['error']}`")
                else:
                    ports = out.get("open_ports") or []
                    p_str = ", ".join(f"`{p['port']}/{p['protocol']} ({p.get('service') or 'open'})`" for p in ports) or "Açık port bulunamadı"
                    blocks.append(f"- **Nmap Hedef:** `{out.get('target')}` (`{out.get('engine')}`) → **Açık Portlar ({out.get('open_count', 0)}):** {p_str}")

            elif t == "wireshark_capture":
                cap = out.get("capture") or {}
                blocks.append(
                    f"- **Wireshark / TShark PCAP:** `{cap.get('pcap_path')}` (`{cap.get('packets_captured', 0)}` paket, Analiz Motoru: `{out.get('dissector_engine')}`)"
                )
                if out.get("ui_launched"):
                    blocks.append(f"- **Masaüstü Arayüz:** `{out['ui_launched'].get('opened')}`")

            elif t == "cve_lookup":
                advs = out.get("advisories") or []
                top_ids = ", ".join(f"`{a.get('id')}`" for a in advs[:5]) or "Kayıt yok"
                blocks.append(f"- **Google OSV Canlı Sorgu (`{out.get('package')}`):** Toplam `{out.get('total_found', 0)}` zafiyet kaydı (Örnekler: {top_ids})")

            elif t == "web_search":
                res_cnt = out.get("results_count", 0)
                blocks.append(f"- **Canlı İnternet Araması (`{out.get('query')}`):** `{res_cnt}` güncel kaynak incelendi")

        if blocks:
            return "\n".join(blocks) + "\n"
        return ""

    async def stream_turn(
        self,
        messages: List[Dict[str, str]],
        temperature: float = 0.6,
        top_p: float = 0.95,
        num_predict: int = 6144,
    ) -> AsyncGenerator[Dict[str, Any], None]:
        """
        Unified Qwen3-14B Reasoning + ReAct Streaming Generator.
        Yields:
        - {"type": "status", "message": "..."}
        - {"type": "tool_start", ...} / {"type": "tool_result", ...}
        - {"type": "think", "content": "..."}   <-- Live Chain-of-Thought math/architecture reasoning
        - {"type": "token", "content": "..."}   <-- Final polished answer
        - {"type": "done", "tools_used": count}
        """
        valid_msgs = [
            {"role": m["role"], "content": strip_think_tags(m["content"])}
            for m in messages
            if m.get("role") in ("user", "assistant") and m.get("content")
        ]
        user_msg = valid_msgs[-1]["content"] if valid_msgs else ""
        has_prior_turns = len(valid_msgs) >= 3
        is_followup = self._is_followup_message(user_msg, has_prior_turns=has_prior_turns)
        is_critique = self._is_critique_paste(user_msg)
        prior_user_text = valid_msgs[-3]["content"] if (has_prior_turns and valid_msgs[-3]["role"] == "user") else ""
        solver_context = f"{prior_user_text}\n\n[KULLANICI DÜZELTME NOTU]:\n{user_msg}" if (is_critique and prior_user_text) else user_msg

        async with aiohttp.ClientSession(timeout=aiohttp.ClientTimeout(total=360)) as session:
            yield {"type": "status", "message": "Nur (14B Reasoning) görev planlaması yapıyor..."}
            planned_tools = await self.plan_tools(
                session, user_msg, is_followup=is_followup, full_context_text=solver_context
            )

            tool_observations = []
            for idx, t in enumerate(planned_tools):
                tname = t["name"]
                targs = t.get("args", {})
                icon, label = TOOL_LABELS.get(tname, ("🛠️", tname))
                yield {
                    "type": "tool_start",
                    "id": idx,
                    "tool": tname,
                    "icon": icon,
                    "label": label,
                    "args": targs,
                }

                t0 = time.perf_counter()
                res = await self.execute_tool(session, tname, targs, user_msg=solver_context)
                dt = round(time.perf_counter() - t0, 2)

                yield {
                    "type": "tool_result",
                    "id": idx,
                    "tool": tname,
                    "icon": icon,
                    "label": label,
                    "args": targs,
                    "elapsed_s": dt,
                    "result": res,
                }
                tool_observations.append({
                    "tool": tname,
                    "args": targs,
                    "output": res,
                })

            if is_followup:
                clean_history = valid_msgs[-5:]
            else:
                clean_history = [{"role": "user", "content": user_msg}]

            critique_note = (
                "\n\nÖNEMLİ TALİMAT: Kullanıcı önceki yanıta ait bir değerlendirme/eleştiri metni paylaştı. "
                "Değerlendirme metnini özetleme veya 'Hata yaptım' şablonu yazma; doğrudan ORİJİNAL SORUNUN 1., 2. ve 3. maddelerini "
                "tüm teknik hataları gidererek ve Python kod yürütücünün gerçek matematiksel çıktısını kullanarak baştan sona eksiksiz çöz!"
                if is_critique
                else ""
            )

            telemetry_prefix = ""
            if tool_observations:
                telemetry_prefix = self._format_live_telemetry(tool_observations)
                obs_json = json.dumps(tool_observations, ensure_ascii=False, indent=2)[:7000]
                augmented_last = (
                    f"{user_msg}{critique_note}\n\n"
                    f"--- [GERÇEK PYTHON KOD YÜRÜTÜCÜ / SİSTEM ARAÇ ÇIKTILARI (KESİN MATEMATİKSEL GERÇEK)] ---\n"
                    f"{obs_json}\n"
                    f"--- [ÇIKTI SONU] ---\n\n"
                    f"Yukarıdaki gerçek hesaplama çıktısını ve kullanıcının tüm sorularını düşünme aşamasında doğruladıktan sonra "
                    f"asla sahte flag uydurmadan, eksiksiz ve %100 akıcı Türkçe ile yanıtla."
                )
                clean_history[-1] = {"role": "user", "content": augmented_last}
            elif critique_note:
                clean_history[-1] = {"role": "user", "content": user_msg + critique_note}

            final_messages = [{"role": "system", "content": SYNTHESIS_SYSTEM_PROMPT}] + clean_history

            chat_payload = {
                "model": self.model,
                "messages": final_messages,
                "think": True,
                "stream": True,
                "options": {
                    "temperature": max(min(temperature, 0.7), 0.4),
                    "top_p": 0.95,
                    "top_k": 20,
                    "num_ctx": CTX_SIZE,
                    "num_predict": max(num_predict, 5120),
                    "repeat_penalty": 1.04,
                },
            }

            telemetry_emitted = False
            in_inline_think = False
            acc_answer = ""
            seen_paras = set()

            async with session.post(f"{self.ollama_url}/api/chat", json=chat_payload) as resp:
                async for raw_line in resp.content:
                    line = raw_line.decode("utf-8", errors="ignore").strip()
                    if not line:
                        continue
                    try:
                        chunk = json.loads(line)
                    except Exception:
                        continue

                    msg_obj = chunk.get("message") or {}
                    think_tok = msg_obj.get("thinking") or ""
                    if think_tok:
                        yield {"type": "think", "content": think_tok}

                    tok = msg_obj.get("content") or ""
                    if not tok:
                        continue

                    if "<think>" in tok:
                        in_inline_think = True
                        tok = tok.replace("<think>", "")
                    if in_inline_think:
                        if "</think>" in tok:
                            t_part, a_part = tok.split("</think>", 1)
                            if t_part:
                                yield {"type": "think", "content": t_part}
                            in_inline_think = False
                            tok = a_part.lstrip("\n")
                        else:
                            if tok:
                                yield {"type": "think", "content": tok}
                            continue

                    if tok:
                        if telemetry_prefix and not telemetry_emitted:
                            yield {"type": "token", "content": telemetry_prefix}
                            telemetry_emitted = True
                        acc_answer += tok
                        if "\n\n" in tok and (acc_answer.count("```") % 2) == 0:
                            paras = [p.strip() for p in acc_answer.split("\n\n") if len(p.strip()) > 85 and "```" not in p]
                            if paras:
                                norm_p = re.sub(r"\s+", " ", paras[-1].lower())
                                if norm_p in seen_paras:
                                    break
                                seen_paras.add(norm_p)
                        yield {"type": "token", "content": tok}

            if telemetry_prefix and not telemetry_emitted:
                yield {"type": "token", "content": telemetry_prefix}

            yield {"type": "done", "tools_used": len(tool_observations)}
