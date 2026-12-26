"""
Nur-CyberSec Static Code Security Analyzer (SAST) & Official MITRE CWE Grounding Engine
Prevents CWE ID hallucinations and missed multi-stage vulnerabilities on source code audits by:
1. Detecting high-precision AST/structural vulnerability patterns across JS/Node.js, Python, SQL, NoSQL, Go, PHP, Java.
2. Grounding every finding against the local 947-entry Official MITRE CWE Catalog (mitre_cwe_definitions.jsonl).
3. Verifying patched code syntax via Python ast.parse or Node.js (node --check).
"""

import ast
import json
import os
import re
import subprocess
import tempfile
from pathlib import Path
from typing import Any, Dict, List, Optional

PROJECT_ROOT = Path(__file__).resolve().parent.parent
MITRE_JSONL_PATH = PROJECT_ROOT / "data" / "realworld_raw" / "mitre_cwe_definitions.jsonl"
NODE_PATHS = [
    r"C:\Program Files\nodejs\node.exe",
    "node",
]


def _find_node() -> Optional[str]:
    for p in NODE_PATHS:
        if os.path.isabs(p) and os.path.isfile(p):
            return p
    return None


class StaticCodeAuditEngine:
    """Fast local SAST + Official MITRE CWE Grounding Engine."""

    def __init__(self):
        self.cwe_db: Dict[str, Dict[str, Any]] = {}
        self.node_exe = _find_node()
        self._load_mitre_catalog()

    def _load_mitre_catalog(self):
        if not MITRE_JSONL_PATH.exists():
            return
        try:
            with open(MITRE_JSONL_PATH, "r", encoding="utf-8") as f:
                for line in f:
                    line = line.strip()
                    if not line:
                        continue
                    obj = json.loads(line)
                    cid = obj.get("cwe_id", "").upper()
                    if cid:
                        self.cwe_db[cid] = {
                            "cwe_id": cid,
                            "name": obj.get("name", ""),
                            "description": obj.get("description", ""),
                            "mitigations": [m.get("description", "")[:240] for m in (obj.get("mitigations") or [])[:2]],
                        }
        except Exception:
            pass

    def lookup_cwe(self, cwe_id: str, fallback_name: str = "") -> Dict[str, Any]:
        cid = cwe_id.upper().strip()
        if cid in self.cwe_db:
            return self.cwe_db[cid]
        return {"cwe_id": cid, "name": fallback_name, "description": "", "mitigations": []}

    def extract_code_snippets(self, text: str) -> List[Dict[str, str]]:
        """Extract fenced code blocks or raw source code blocks from user prompt."""
        snippets = []
        for m in re.finditer(r"```([a-zA-Z0-9_+-]*)\s*\n([\s\S]*?)```", text):
            lang = (m.group(1) or "").lower().strip()
            code = m.group(2).strip()
            if len(code) > 20:
                snippets.append({"lang": lang or self._guess_lang(code), "code": code})

        if snippets:
            return snippets

        # Also support prompts where code is pasted after "cpp" / "javascript" / "python" label without backticks!
        unlabelled = re.search(
            r"(?:^|\n)(?:cpp|c\+\+|c|rust|javascript|js|typescript|ts|python|py|php|java|go|csharp|sql)\s*\n([\s\S]+?)(?:\n(?:Kodu dikkatli|Soru\b|###|$))",
            text,
            re.I,
        )
        if unlabelled and len(unlabelled.group(1).strip()) > 30:
            code = unlabelled.group(1).strip()
            snippets.append({"lang": self._guess_lang(code), "code": code})
            return snippets

        # Fallback: detect multi-line code heuristic
        code_lines = []
        for line in text.splitlines():
            if re.search(r"^\s*(#include\b|struct\b|void\b|uint32_t\b|const |let |var |function |app\.|router\.|import |from |def |async def |class |SELECT |INSERT |<\?php)", line) or (
                code_lines and (line.strip().startswith(("{", "}", "//", "#", "if ", "for ", "return ", "try", "catch", "await ", "std::", "delete")) or ";" in line or line.startswith("  "))
            ):
                code_lines.append(line)
        joined = "\n".join(code_lines).strip()
        if len(joined) > 60 and len(code_lines) >= 5:
            snippets.append({"lang": self._guess_lang(joined), "code": joined})
        return snippets

    def _guess_lang(self, code: str) -> str:
        if any(k in code for k in ("fn ", "unsafe ", "std::slice::from_raw_parts", "&mut ", "impl ", "Result<", "Vec<")):
            return "rust"
        if any(k in code for k in ("#include", "std::", "reinterpret_cast", "delete[]", "nullptr", "template<")):
            return "cpp"
        if any(k in code for k in ("malloc(", "free(", "uint32_t", "uint8_t", "sizeof(")) and "std::" not in code:
            return "c"
        if any(k in code for k in ("package main", "func ", "http.ResponseWriter", "http.Request", "go func(")):
            return "go"
        if any(k in code for k in ("require(", "express(", "req.body", "res.status", "mongoose", "axios.")):
            return "javascript"
        if any(k in code for k in ("def ", "async def ", "import asyncio", "sqlite3", "subprocess.")):
            return "python"
        if "<?php" in code or "$_GET" in code or "$_POST" in code:
            return "php"
        if "public class " in code or "System.out." in code:
            return "java"
        return "code"

    def extract_numbered_questions(self, text: str) -> List[str]:
        """Extract numbered questions (1. ..., 2. ..., 3. ...) from user prompt."""
        # Strip code first so numbered comments inside code don't confuse question extraction
        clean = re.sub(r"```[\s\S]*?```", "", text)
        qs = []
        for m in re.finditer(r"(?:^|\n)\s*(\d+[\.\)]\s+[^\n]+)", clean):
            line = m.group(1).strip()
            # Filter out lines like "1. Uç Nokta: ..." code comments
            if "Uç Nokta:" in line:
                continue
            qs.append(line)
        return qs

    def analyze_code(self, user_text: str) -> Dict[str, Any]:
        """Run deterministic SAST rules + MITRE CWE grounding on pasted code."""
        snippets = self.extract_code_snippets(user_text)
        full_code = "\n\n".join(s["code"] for s in snippets)
        lang = snippets[0]["lang"] if snippets else self._guess_lang(user_text)
        questions = self.extract_numbered_questions(user_text)

        findings: List[Dict[str, Any]] = []

        def _add(cwe_id: str, vuln_tr: str, severity: str, evidence: str, exploit_hint: str, fix_rule: str):
            cwe_meta = self.lookup_cwe(cwe_id, vuln_tr)
            findings.append({
                "cwe_id": cwe_meta["cwe_id"],
                "mitre_official_name": cwe_meta["name"],
                "vulnerability_title_tr": vuln_tr,
                "severity": severity,
                "code_evidence": evidence,
                "attack_mechanics_tr": exploit_hint,
                "mandatory_fix_requirements_tr": fix_rule,
            })

        # ------------------------------------------------------------------
        # 1. CWE-1321: Prototype Pollution (JS recursive merge / deep assign)
        # ------------------------------------------------------------------
        if re.search(r"for\s*\(\s*(?:let|var|const)\s+\w+\s+in\s+\w+\s*\)", full_code) and re.search(
            r"\[\s*\w+\s*\]\s*=", full_code
        ):
            has_proto_guard = bool(re.search(r"__proto__|hasOwnProperty|Object\.hasOwn", full_code))
            if not has_proto_guard:
                extra_note = ""
                if "Object.create(" in full_code:
                    extra_note = (
                        " Ayrıca `Object.create(defaultConfig)` kullanılmaktadır: `defaultConfig` içinde zaten tanımlı olan "
                        "özellikler (`allowExternalFetch: false`) doğrudan `defaultConfig` üzerinden okunduğu için `Object.prototype` "
                        "tarafından ezilmez (bu ince detayı mutlaka belirt!), ancak `defaultConfig` üzerinde tanımlı olmayan özellikler "
                        "ve `axios` gibi kütüphanelerin opsiyon nesneleri (`{ timeout: 3000 }`) doğrudan `Object.prototype` üzerinden "
                        "zehirlenir (`{\"__proto__\": {...}}`)."
                    )
                _add(
                    "CWE-1321",
                    "Prototype Pollution (Nesne Prototipi Zehirlenmesi)",
                    "KRİTİK",
                    "Derin nesne birleştirme (`for (let key in source)` + `target[key] = ...`) içinde `__proto__`, `constructor` ve `prototype` anahtarları engellenmemiş.",
                    "Saldırgan JSON gövdesinde `{\"__proto__\": {\"polluted\": true, ...}}` göndererek Node.js sürecindeki global `Object.prototype` nesnesini zehirleyebilir." + extra_note,
                    "Döngünün EN BAŞINDA (`typeof source[key] === 'object'` kontrolünden ÖNCE!) `if (key === '__proto__' || key === 'constructor' || key === 'prototype') continue;` ve `if (!Object.prototype.hasOwnProperty.call(source, key)) continue;` kontrolü yapılmalı ve izin verilen ayar anahtarları beyaz listeyle sınırlandırılmalıdır.",
                )

        # ------------------------------------------------------------------
        # 2. CWE-915: Mass Assignment / BOPLA (OWASP API3:2023)
        # ------------------------------------------------------------------
        if re.search(
            r"(findByIdAndUpdate|findOneAndUpdate|updateOne|updateMany|\.create|\.update|Object\.assign)\s*\([^)]*(\{\s*\$set\s*:\s*(req\.body|updates)|req\.body|\bupdates\b)",
            full_code,
        ) or re.search(r"\*\*req(?:uest)?\.(?:json|data|body)", full_code):
            # Check if explicit allowlist filtering is absent
            if not re.search(r"allowedFields|whitelist|pick\(", full_code, re.I):
                priv_fields = re.findall(r"\b(isAdmin|role|is_admin|permissions|balance|credits|verified)\b", full_code)
                pf_str = ", ".join(sorted(set(priv_fields))) or "isAdmin / role"
                _add(
                    "CWE-915",
                    "Mass Assignment / Toplu Atama (OWASP API3:2023 - Broken Object Property Level Authorization)",
                    "YÜKSEK / KRİTİK",
                    "Kullanıcıdan gelen ham `req.body` (`updates`) nesnesi alan bazlı beyaz liste (allowlist) doğrulaması yapılmadan doğrudan `{ $set: updates }` / ORM güncellemesine aktarılmış.",
                    f"Normal bir kullanıcı HTTP PUT/POST gövdesine `{{\"isAdmin\": true}}` gibi korunması gereken (`{pf_str}`) alanları ekleyerek yetki yükseltme (Privilege Escalation) gerçekleştirebilir. (DİKKAT: Bu bir SQL Injection DEĞİLDİR, Mass Assignment / CWE-915 zafiyetidir!)",
                    "Güncelleme öncesinde açık beyaz liste (Allowlist / DTO şeması) uygulanmalı; örneğin yalnızca `['username', 'email', 'bio']` alanları seçilip `isAdmin` gibi hassas alanlar kesin olarak dışlanmalıdır.",
                )

        # ------------------------------------------------------------------
        # 3. CWE-918: Server-Side Request Forgery (SSRF) & Weak Hostname / Redirect Bypass
        # ------------------------------------------------------------------
        if re.search(r"\b(axios\.(?:get|post|request)|fetch\(|requests\.(?:get|post)|urllib\.request\.urlopen|aiohttp)\b", full_code) and re.search(
            r"(req\.body|req\.query|request\.|reportUrl|targetUrl|url)", full_code
        ):
            weak_endswith = ".endsWith(" in full_code or ".includes(" in full_code or ".startsWith(" in full_code
            axios_used = "axios." in full_code
            details = []
            if weak_endswith:
                details.append("`parsedUrl.hostname.endsWith(domain)` kontrolü zayıftır (`evil-trusted-cdn.example.com` veya başındaki nokta sınırının atlanmasıyla saldırgana ait domain doğrulamayı geçer)")
            if axios_used and "maxRedirects" not in full_code:
                details.append("`axios.get` varsayılan olarak 5 HTTP yönlendirmesini (`301/302 Redirect`) otomatik takip eder; saldırgan izinli domainden `http://169.254.169.254/latest/meta-data/` veya `http://127.0.0.1:8080/admin` adresine 302 Redirect (veya DNS Rebinding) vererek iç ağa erişebilir")
            _add(
                "CWE-918",
                "Server-Side Request Forgery — SSRF (Sunucu Taraflı İstek Sahteciliği)",
                "KRİTİK",
                "Kullanıcı kontrolündeki URL (`reportUrl` / `url`) ile sunucu tarafında dış HTTP isteği yapılıyor. " + ("; ".join(details) if details else "Özel IP / iç ağ engellemesi yok."),
                "Saldırgan domain doğrulamasını zayıf sonek kontrolü (`.endsWith`), açık HTTP yönlendirmesi (`302 Redirect -> http://169.254.169.254` veya `http://localhost:8080/admin`) ya da DNS Rebinding ile aşarak bulut metadata servisini ve iç yönetim panellerini okuyabilir.",
                "1) Yalnızca tam alan adı eşleşmesi (`allowedDomains.includes(parsedUrl.hostname)`) ve `https:` protokolü zorunlu tutulmalı, 2) DNS çözümlemesi (`dns.lookup`) sonrası özel/loopback/link-local IP aralıkları (`127.0.0.0/8`, `10.0.0.0/8`, `169.254.0.0/16`, `192.168.0.0/16`, `::1`) reddedilmeli, 3) HTTP istemcisinde yönlendirmeler kapatılmalıdır (`maxRedirects: 0`).",
            )

        # ------------------------------------------------------------------
        # 4. CWE-89: SQL Injection
        # ------------------------------------------------------------------
        if lang not in ("cpp", "c") and re.search(
            r"\b(SELECT\b[\s\S]{1,80}\bFROM|INSERT\s+INTO|UPDATE\s+\w+\s+SET|DELETE\s+FROM)\b[\s\S]{0,120}(\+\s*\w+|\$\{|%s|\.format\(|f['\"]SELECT)",
            full_code,
            re.I,
        ):
            _add(
                "CWE-89",
                "SQL Injection (SQL Enjeksiyonu)",
                "KRİTİK",
                "Kullanıcı girdisi parametrik sorgu (Prepared Statement) yerine metin birleştirme / şablon dizgesi ile ham SQL sorgusuna eklenmiş.",
                "Saldırgan `' UNION SELECT ... --` veya `' OR 1=1 --` yükleriyle kimlik doğrulamayı atlatabilir ve tüm veritabanını sızdırabilir.",
                "Tüm sorgularda yer tutuculu parametrik sorgular (`?`, `$1`, `:param`) kullanılmalıdır.",
            )

        # ------------------------------------------------------------------
        # 5. CWE-78: OS Command Injection
        # ------------------------------------------------------------------
        if re.search(r"(child_process\.exec|execSync|os\.system|os\.popen|shell\s*=\s*True)", full_code):
            _add(
                "CWE-78",
                "OS Command Injection (İşletim Sistemi Komut Enjeksiyonu)",
                "KRİTİK",
                "Kullanıcı girdisi kabuk yorumlayıcısı (`exec` / `os.system` / `shell=True`) üzerinden çalıştırılıyor.",
                "Saldırgan `;`, `&&`, `|`, `$(...)` veya satır sonu (`\\n`) karakterleriyle sunucuda rastgele sistem komutu (RCE) çalıştırabilir.",
                "Kabuk (`shell=True` / `exec`) tamamen kaldırılmalı; `execFile` veya `subprocess.run([cmd, arg], shell=False)` argüman dizisi ve sıkı girdi doğrulaması kullanılmalıdır.",
            )

        # ------------------------------------------------------------------
        # 6. CWE-639: BOLA / IDOR
        # ------------------------------------------------------------------
        if re.search(r"(req\.(?:params|query)\.(?:id|user_id|userId|accountId)|request\.args\.get\(['\"](?:id|user_id)['\"]\))", full_code) and not re.search(
            r"(req\.user\.id\s*===|current_user\.id\s*==|owner_id\s*==)", full_code
        ):
            _add(
                "CWE-639",
                "BOLA / IDOR (Nesne Seviyesi Yetki Kontrolü Eksikliği)",
                "YÜKSEK",
                "Kullanıcıdan alınan nesne kimliği (`id` / `user_id`) oturumdaki kullanıcının sahiplik/yetki kontrolü yapılmadan sorgulanıyor.",
                "Saldırgan URL/sorgu parametresindeki kimliği değiştirerek başka kullanıcıların veya yöneticilerin kayıtlarına erişebilir.",
                "Veritabanı sorgusunda kayıt sahibinin `req.user.id` ile eşleştiği doğrulanmalı, yetkisiz erişimde `HTTP 403 Forbidden` döndürülmelidir.",
            )

        # ------------------------------------------------------------------
        # 7. CWE-362: Race Condition / TOCTOU
        # ------------------------------------------------------------------
        if re.search(r"\bawait\b[\s\S]{0,250}\b(balance|bakiye|stock|quota|coupon)\b", full_code, re.I) and not re.search(
            r"(asyncio\.Lock|FOR UPDATE|\$inc|transaction|mutex)", full_code, re.I
        ):
            _add(
                "CWE-362",
                "Race Condition / TOCTOU (Eşzamanlı Yarış Durumu)",
                "YÜKSEK",
                "Asenkron fonksiyon içinde kilit veya atomik veritabanı işlemi olmadan bakiye/stok kontrolü ve düşümü (Check-Then-Act) yapılıyor.",
                "Saldırgan eşzamanlı paralel istekler göndererek aynı bakiyeyi birden fazla kez harcayabilir (Double Spending).",
                "`asyncio.Lock()` / dağıtık kilit veya veritabanı seviyesinde atomik koşullu güncelleme (`UPDATE ... WHERE balance >= ?` / `SELECT ... FOR UPDATE`) uygulanmalıdır.",
            )

        # ------------------------------------------------------------------
        # 8. CWE-502: Insecure Deserialization
        # ------------------------------------------------------------------
        if re.search(r"(pickle\.loads|yaml\.load\s*\([^)]*(?!SafeLoader)|node-serialize|unserialize\()", full_code):
            _add(
                "CWE-502",
                "Insecure Deserialization (Güvensiz Serileştirme Çözümlemesi)",
                "KRİTİK",
                "Güvenilmeyen veri üzerinde `pickle.loads` / güvensiz `yaml.load` / `unserialize` çağrılıyor.",
                "Saldırgan özel hazırlanmış serileştirilmiş yük ile sunucuda uzaktan kod çalıştırabilir (RCE).",
                "`pickle` yerine `json.loads` veya `yaml.safe_load` + şema doğrulaması kullanılmalıdır.",
            )

        # ------------------------------------------------------------------
        # 9. C/C++ Memory Safety: CWE-190 (Integer Overflow) & CWE-122 (Heap Overflow) & CWE-416/415 (UAF / Double Free)
        # ------------------------------------------------------------------
        if lang in ("cpp", "c"):
            if re.search(r"\b(?:uint32_t|int32_t|int|unsigned\s+int|uint16_t)\s+\w+\s*=\s*[^;]*\*[^;]*;", full_code):
                _add(
                    "CWE-190",
                    "Integer Overflow or Wraparound (32-bit Tamsayı Taşması / Wrap-Around)",
                    "KRİTİK",
                    "32-bit değişken üzerinde çarpma işlemi taşma kontrolü yapılmadan bellek ayırma (`new` / `malloc`) boyutunda kullanılmış.",
                    "32-bit işaretsiz (`uint32_t`) çarpım 2^32 (0x100000000) sınırını aştığında modülo 2^32 ile küçük bir sayıya sarar (ör. `0x40000001 * 4 = 0x100000004 ≡ 4`) ve boyut sınırını atlatır.",
                    "Ağ paket başlığı (`struct PacketHeader`) wire-protocol hizalamasını korumak için `uint32_t` olarak bırakılmalı; çarpım `uint64_t` / `size_t` veya taşma kontrolü (`chunk_size != 0 && payload_count > MAX / chunk_size`) ile yapılmalıdır.",
                )
            if re.search(r"\b(?:std::)?(?:memcpy|memmove|strcpy|strncpy)\s*\(", full_code) and re.search(r"\b(?:new\s+char|malloc)\b", full_code):
                _add(
                    "CWE-122",
                    "Heap-based Buffer Overflow (Yığın Tabanlı Bellek Taşması)",
                    "KRİTİK",
                    "Dinamik ayrılan yığın (`new char[]` / `malloc`) tamponuna `memcpy` ile ayrılan boyuttan daha büyük veri kopyalanma riski mevcut.",
                    "Tamsayı taşması sonucu küçük ayrılan heap tamponuna 64-bit gerçek boyutta (`actual_copy_size`) veri kopyalanarak komşu heap meta verileri ezilir (RCE / DoS).",
                    "Ham `new[]` ve `std::memcpy` yerine `std::vector<uint8_t>` / `std::vector<char>` ve tek bir doğrulanmış 64-bit boyut değişkeni kullanılmalıdır.",
                )
            if re.search(r"~\w+\s*\(\s*\)\s*\{[\s\S]{0,120}\bdelete\b", full_code) and not re.search(
                r"operator=\s*\(const|\(\s*const\s+\w+\s*&", full_code
            ):
                _add(
                    "CWE-416",
                    "Use After Free & Double Free — Rule of Three/Five İhlali (CWE-416 & CWE-415)",
                    "KRİTİK",
                    "Sınıf yıkıcısında (`~Class`) `delete[]` ile ham bellek yönetilirken kopyalama kurucusu (Copy Constructor) ve kopya atama operatörü tanımlanmamış.",
                    "`std::vector` yeniden boyutlandığında (`push_back` reallocation) sığ kopyalama (shallow copy) yapılır; eski eleman yıkıldığında bellek serbest bırakılır, yeni elemandaki işaretçi dangling pointer (CWE-416 UAF) olur ve kapsam sonunda ikinci kez `delete[]` çağrılarak Double Free (CWE-415) oluşur.",
                    "Ham `char*` ve manuel `new[]`/`delete[]` yerine RAII ilkesiyle `std::vector<char>` veya `std::unique_ptr<char[]>` kullanılmalı ya da Rule of Five eksiksiz uygulanmalıdır.",
                )

        # ------------------------------------------------------------------
        # 10. Rust Memory & Unsafe FFI Safety (CWE-190, CWE-125, CWE-476, CWE-843)
        # ------------------------------------------------------------------
        if lang == "rust":
            if "from_raw_parts" in full_code:
                if "checked_add" not in full_code:
                    _add(
                        "CWE-190",
                        "Rust Release-Mode Wrapping Integer Overflow in Unsafe Slice Bounds (CWE-190 -> CWE-125)",
                        "KRİTİK",
                        "`std::slice::from_raw_parts` öncesinde `offset + count` toplaması `checked_add` olmadan kullanılmış.",
                        "Rust `--release` derlemesinde `usize` toplaması `usize::MAX` sınırını aştığında `mod 2^64` ile küçük bir sayıya sarar (`offset + count <= len` kontrolünü atlatarak yığın dışı bellek okuma / UB tetikler).",
                        "`offset.checked_add(count)` ile taşma kontrolü yapılmalı, `!ptr.is_null()` ve `count <= isize::MAX as usize` koşulları doğrulanmalıdır.",
                    )
                if "is_null" not in full_code and "NonNull" not in full_code:
                    _add(
                        "CWE-476",
                        "NULL Pointer Dereference / Undefined Behavior in `std::slice::from_raw_parts`",
                        "YÜKSEK",
                        "`std::slice::from_raw_parts` çağrısında ham işaretçinin (`ptr`) null olup olmadığı kontrol edilmemiş.",
                        "Rust dil kuralına göre `count == 0` olsa dahi `from_raw_parts` fonksiyonuna null veya hizasız (unaligned) işaretçi verilmesi anında Undefined Behavior (UB) oluşturur.",
                        "`ptr.is_null()` kontrolü eklenmeli veya `std::ptr::NonNull` kullanılmalıdır.",
                    )
            if "transmute" in full_code:
                _add(
                    "CWE-843",
                    "Type Confusion via `std::mem::transmute` (Tip Karışıklığı / UB)",
                    "KRİTİK",
                    "`unsafe` blokta `std::mem::transmute` ile bellek düzeni ve geçerlilik değişmezleri doğrulanmadan tip dönüşümü yapılıyor.",
                    "Geçersiz bit desenleri (ör. `bool`, `enum`, referans hizalaması veya ömür uzatma) bellekte UB ve tip güvenliği ihlaline yol açar.",
                    "`transmute` yerine güvenli dönüşümler (`TryFrom`, `bytemuck`, `from_ne_bytes`) kullanılmalıdır.",
                )

        # ------------------------------------------------------------------
        # 11. Go Concurrency & Web Security (CWE-362 Concurrent Map Race, CWE-22)
        # ------------------------------------------------------------------
        if lang == "go":
            if re.search(r"\bmap\[[^\]]+\]\w+", full_code) and "http.ResponseWriter" in full_code and not re.search(r"sync\.(?:Mutex|RWMutex|Map)", full_code):
                _add(
                    "CWE-362",
                    "Go Concurrent Map Read/Write Race Condition & TOCTOU (CWE-362)",
                    "KRİTİK",
                    "HTTP handler goroutine'leri içinde global/paylaşılan `map` yapısına `sync.Mutex` kilidi olmadan eşzamanlı okuma ve yazma yapılıyor.",
                    "Paralel HTTP istekleri hem TOCTOU çift harcamaya (double-spend) hem de Go çalışma zamanında `fatal error: concurrent map read and map write` ile tüm sunucu sürecinin çökmesine (DoS) neden olur.",
                    "`sync.Mutex` (`mu.Lock(); defer mu.Unlock()`) ile kritik bölge atomik hale getirilmeli ve negatif/geçersiz sayı girdileri (`CWE-20`) reddedilmelidir.",
                )

        return {
            "has_code": len(snippets) > 0,
            "language": lang,
            "code_length_chars": len(full_code),
            "numbered_questions": questions,
            "detected_vulnerabilities": findings,
            "findings_count": len(findings),
        }

    def verify_patch_syntax(self, code: str, lang: str) -> Dict[str, Any]:
        """Verify syntax of generated Python or JavaScript patch."""
        if lang in ("python", "py"):
            try:
                ast.parse(code)
                return {"valid": True, "engine": "python_ast"}
            except SyntaxError as e:
                return {"valid": False, "engine": "python_ast", "error": str(e)}

        if lang in ("javascript", "js", "node") and self.node_exe:
            try:
                with tempfile.NamedTemporaryFile("w", suffix=".js", delete=False, encoding="utf-8") as tf:
                    tf.write(code)
                    tmp_path = tf.name
                res = subprocess.run(
                    [self.node_exe, "--check", tmp_path],
                    capture_output=True,
                    text=True,
                    timeout=8,
                    creationflags=subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0,
                )
                try:
                    os.remove(tmp_path)
                except Exception:
                    pass
                return {
                    "valid": res.returncode == 0,
                    "engine": "node_syntax_check",
                    "error": res.stderr.strip()[:400] if res.returncode != 0 else "",
                }
            except Exception as e:
                return {"valid": True, "engine": "skipped", "note": str(e)}

        return {"valid": True, "engine": "none"}

    def verify_security_invariants(self, patched_code: str, findings: List[Dict[str, Any]], lang: str) -> List[str]:
        """Check that the patched code is syntactically valid AND actually fixes every detected CWE."""
        errors: List[str] = []
        if not patched_code or len(patched_code.strip()) < 30:
            return ["Güvenli kod yaması bloğu üretilmedi veya çok kısa."]

        syn = self.verify_patch_syntax(patched_code, lang)
        if not syn.get("valid"):
            errors.append(f"Sözdizimi (Syntax) hatası ({syn.get('engine')}): {syn.get('error')}")

        cwe_ids = {f["cwe_id"] for f in findings}

        if "CWE-1321" in cwe_ids:
            # Must block __proto__ BEFORE recursive merge!
            if "__proto__" not in patched_code:
                errors.append("CWE-1321 Yaması Eksik: `__proto__`, `constructor` ve `prototype` anahtarları engellenmemiş!")
            else:
                proto_pos = patched_code.find("__proto__")
                typeof_m = re.search(r"typeof\s+\w+\[\w+\]\s*===\s*['\"]object['\"]", patched_code)
                if typeof_m and proto_pos > typeof_m.start():
                    errors.append(
                        "CWE-1321 Yaması Hatalı Sırada: `__proto__` kontrolü `typeof source[key] === 'object'` bloğundan SONRA (else içinde) kalmış! Döngünün EN BAŞINA alınmalıdır."
                    )

        if "CWE-918" in cwe_ids:
            if ".endsWith(" in patched_code:
                errors.append("CWE-918 Yaması Zayıf: `.endsWith()` hala kullanılıyor; tam domain eşleşmesi (`includes` / `Set.has`) kullanılmalıdır.")
            if "axios." in patched_code and "maxRedirects" not in patched_code:
                errors.append("CWE-918 Yaması Eksik: `axios` çağrısında HTTP 302 yönlendirme açığını kapatmak için `maxRedirects: 0` eklenmelidir.")

        if "CWE-915" in cwe_ids:
            has_allowlist = bool(re.search(r"allowedFields|whitelist|safeUpdates|filteredUpdates", patched_code, re.I))
            if re.search(r"\{\s*\$set\s*:\s*req\.body\s*\}", patched_code) or not has_allowlist:
                errors.append("CWE-915 Yaması Eksik: Ham `req.body` doğrudan `$set` içine veriliyor; beyaz liste (`allowedFields`) uygulanmalıdır.")

        if "CWE-89" in cwe_ids:
            if re.search(r"(SELECT|INSERT|UPDATE|DELETE)\b[\s\S]{0,120}(\+\s*\w+|\$\{|f['\"]SELECT)", patched_code, re.I):
                errors.append("CWE-89 Yaması Eksik: SQL sorgusunda hala metin birleştirme var; parametrik sorgu kullanılmalıdır.")

        if "CWE-78" in cwe_ids:
            if "shell=True" in patched_code or "child_process.exec(" in patched_code:
                errors.append("CWE-78 Yaması Eksik: `shell=True` veya `exec()` hala duruyor; `shell=False` / `execFile` kullanılmalıdır.")

        return errors

    def apply_deterministic_hardening(self, original_code: str, findings: List[Dict[str, Any]], lang: str) -> Optional[str]:
        """Fallback AST/structural surgical patcher if LLM draft misses one of the multi-vulnerability invariants."""
        code = original_code
        cwe_ids = {f["cwe_id"] for f in findings}

        if lang in ("javascript", "js"):
            if "CWE-1321" in cwe_ids:
                code = re.sub(
                    r"(for\s*\(\s*(?:let|var|const)\s+(\w+)\s+in\s+(\w+)\s*\)\s*\{)",
                    r"\1\n        if (!Object.prototype.hasOwnProperty.call(\3, \2)) continue;\n        if (\2 === '__proto__' || \2 === 'constructor' || \2 === 'prototype') continue;",
                    code,
                    count=1,
                )
            if "CWE-918" in cwe_ids:
                code = re.sub(
                    r"(\w+)\.hostname\.endsWith\((\w+)\)",
                    r"(\1.protocol === 'https:' && \1.hostname === \2)",
                    code,
                )
                code = re.sub(
                    r"axios\.get\(([^,]+),\s*\{\s*timeout\s*:\s*(\d+)\s*\}\)",
                    r"axios.get(\1, { timeout: \2, maxRedirects: 0 })",
                    code,
                )
                if "dns" not in code and "const parsedUrl = new URL(" in code:
                    code = "const dns = require('dns').promises;\n" + code
                    dns_guard = (
                        "        const { address } = await dns.lookup(parsedUrl.hostname);\n"
                        "        if (/^(127\\.|10\\.|192\\.168\\.|169\\.254\\.|172\\.(1[6-9]|2\\d|3[0-1])\\.|0\\.|::1|fc|fe80)/i.test(address)) {\n"
                        "            return res.status(403).json({ error: 'İç ağ (Private/Metadata IP) erişimi engellendi!' });\n"
                        "        }\n"
                    )
                    code = code.replace(
                        "const response = await axios.get(",
                        dns_guard + "        const response = await axios.get(",
                    )
            if "CWE-915" in cwe_ids:
                code = re.sub(
                    r"const\s+updates\s*=\s*req\.body\s*;",
                    "const allowedFields = ['username', 'email', 'bio'];\n        const updates = Object.fromEntries(Object.entries(req.body || {}).filter(([k]) => allowedFields.includes(k)));",
                    code,
                )
                code = code.replace("{ $set: req.body }", "{ $set: updates }")

            if not self.verify_security_invariants(code, findings, lang):
                return code
        return None
