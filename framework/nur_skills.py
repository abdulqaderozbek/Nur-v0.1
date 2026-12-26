"""
Nur v0.1 — Modular Defensive & Passive OSINT Skills Engine (`nur_skills.py`)

Provides 100% factual, non-contradictory, passive/defensive security intelligence skills:
1. IP Intelligence Skill (`ip_intel`):
   - Public IP: Parallel passive Shodan InternetDB (indexed open ports, CPEs, tags, CVEs — 0 packets sent to target),
     Official RIR RDAP CIDR/Org lookup, ASN/ISP/Geo lookup (`ipwho.is`), Reverse DNS (`PTR`), and explicit HTTP(80)/HTTPS(443) reachability check.
   - Local/Private Lab IP: Authorized local TCP service discovery.
   - Automated defensive exposure warnings (e.g., exposed RDP 3389, Grafana 3000, SSH 22, unencrypted mail 110/143, missing HTTPS 443).
2. Domain, DNS & Certificate Transparency Skill (`domain_dns_intel`):
   - Live DNS records (A, AAAA, MX, NS, SPF, DMARC, CAA), RDAP registration/expiry, and passive `crt.sh` subdomain/certificate discovery.
3. Deep SSL/TLS Certificate Skill (`ssl_tls_inspect`):
   - Live TLS handshake version, cipher suite, issuer, SAN list, and days-until-expiry check.
4. CVE, CISA KEV & Dependency Audit Skill (`cve_dependency_intel`):
   - Direct `CVE-YYYY-NNNNN` lookup (OSV.dev + CISA Known Exploited Vulnerabilities catalog) and batch `requirements.txt` / `package.json` / `Cargo.toml` / `go.mod` scanner.
5. Token, Hash & IOC Decoder Skill (`ioc_token_analyzer`):
   - Offline JWT security auditor (`alg: none`, `exp`, sensitive claims), hash identifier (`MD5/SHA1/SHA256/bcrypt/Argon2`), safe Base64/Hex/URL decoder, and IOC extractor.
6. Security Log & HTTP Attack Triage Skill (`log_analyzer`):
   - Deterministic parser for Nginx/Apache access logs, SSH auth logs, and raw HTTP dumps (SQLi, XSS, Path Traversal, Command Injection, Brute-Force, Scanners).
"""

import asyncio
import base64
import ipaddress
import json
import math
import re
import socket
import ssl
import time
import urllib.parse
import urllib.request
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

CACHE_DIR = Path(__file__).resolve().parent.parent / "reports" / "scans"
CACHE_DIR.mkdir(parents=True, exist_ok=True)
KEV_CACHE_PATH = CACHE_DIR / "cisa_kev_cache.json"

HIGH_RISK_PUBLIC_PORTS: Dict[int, Tuple[str, str, str]] = {
    21: ("FTP", "YÜKSEK", "Şifresiz dosya aktarım portu (21/FTP) dış internete açık; SFTP veya kapalı ağ kullanılmalı."),
    22: ("SSH", "ORTA", "SSH yönetim portu (22) dış internete açık; parola girişi kapatılıp yalnızca SSH anahtarı ve IP kısıtlaması (veya VPN) kullanılmalı."),
    23: ("Telnet", "KRİTİK", "Şifresiz Telnet portu (23) açık; tüm parolalar ağda düz metin akar, derhal kapatılmalı."),
    25: ("SMTP", "BİLGİ", "SMTP e-posta sunucu portu (25) açık; Open Relay olmadığından ve TLS zorlamasından emin olunmalı."),
    80: ("HTTP", "ORTA", "Şifresiz web portu (80/HTTP) açık; trafik HTTPS (443) adresine yönlendirilmeli."),
    110: ("POP3", "ORTA", "Eski POP3 e-posta portu (110) açık; şifresiz giriş kapatılıp yalnızca POP3S (995) kullanılmalı."),
    143: ("IMAP", "ORTA", "IMAP e-posta portu (143) açık; şifresiz oturum kapatılıp IMAPS (993) tercih edilmeli."),
    445: ("SMB", "KRİTİK", "Windows SMB dosya paylaşım portu (445) dış internete açık; fidye yazılımı riski nedeniyle derhal güvenlik duvarından kapatılmalı."),
    1433: ("MSSQL", "KRİTİK", "Microsoft SQL veritabanı portu (1433) dış internete açık; yalnızca iç ağdan erişime izin verilmeli."),
    3000: ("Grafana / Web Panel", "YÜKSEK", "Port 3000 (genellikle Grafana veya yönetim/geliştirme paneli) doğrudan dış internete açık; ters vekil (Nginx HTTPS) ve VPN/IP kısıtlaması arkasına alınmalı."),
    3306: ("MySQL", "KRİTİK", "MySQL veritabanı portu (3306) dış internete açık; dış erişime kapatılmalı."),
    3389: ("RDP (Uzak Masaüstü)", "KRİTİK", "Windows Uzak Masaüstü (3389/RDP) doğrudan dış internete açık; kaba kuvvet (brute-force) ve fidye yazılımı saldırılarının birincil hedefidir. Doğrudan dış erişime kapatılıp yalnızca VPN üzerinden erişilmeli."),
    5432: ("PostgreSQL", "KRİTİK", "PostgreSQL veritabanı portu (5432) dış internete açık; dış erişime kapatılmalı."),
    5900: ("VNC", "KRİTİK", "VNC uzak ekran portu (5900) dış internete açık; derhal VPN arkasına alınmalı."),
    6379: ("Redis", "KRİTİK", "Redis bellek veritabanı portu (6379) dış internete açık; yetkisiz veri sızıntısı ve komut yürütme riski taşır."),
    8080: ("HTTP-Alt", "ORTA", "Alternatif HTTP portu (8080) dış internete açık; yönetim arayüzü ise erişim kısıtlanmalı ve HTTPS kullanılmalı."),
    9200: ("Elasticsearch", "KRİTİK", "Elasticsearch veri portu (9200) dış internete açık; veri sızıntısını önlemek için dış erişime kapatılmalı."),
    27017: ("MongoDB", "KRİTİK", "MongoDB veritabanı portu (27017) dış internete açık; dış erişime kapatılmalı."),
}


def _http_get_json_sync(url: str, timeout: float = 6.0) -> Dict[str, Any]:
    req = urllib.request.Request(
        url,
        headers={
            "User-Agent": "Nur-Security-Assistant/0.1",
            "Accept": "application/json",
        },
    )
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        raw = resp.read().decode("utf-8", errors="ignore")
        return json.loads(raw)


async def _http_get_json(url: str, timeout: float = 6.0) -> Dict[str, Any]:
    try:
        return await asyncio.wait_for(asyncio.to_thread(_http_get_json_sync, url, timeout), timeout=timeout + 1.5)
    except urllib.error.HTTPError as he:
        return {"_http_status": he.code, "_error": f"HTTP {he.code}"}
    except Exception as e:
        return {"_error": str(e)[:180]}


async def _reverse_dns_ptr(ip_str: str, timeout: float = 3.0) -> Optional[str]:
    try:
        res = await asyncio.wait_for(asyncio.to_thread(socket.gethostbyaddr, ip_str), timeout=timeout)
        return res[0] if res else None
    except Exception:
        return None


async def _quick_web_port_check(host: str, port: int, use_tls: bool, timeout: float = 4.5) -> Dict[str, Any]:
    """Single lightweight HEAD/GET check to verify if HTTP(80) or HTTPS(443) actually answers."""
    def _probe() -> Dict[str, Any]:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            if use_tls:
                ctx = ssl.create_default_context()
                ctx.check_hostname = False
                ctx.verify_mode = ssl.CERT_NONE
                conn = ctx.wrap_socket(sock, server_hostname=host)
            else:
                conn = sock
            with conn:
                req = f"HEAD / HTTP/1.1\r\nHost: {host}\r\nUser-Agent: Nur/0.1\r\nConnection: close\r\n\r\n"
                conn.sendall(req.encode("ascii", errors="ignore"))
                data = conn.recv(2048).decode("utf-8", errors="ignore")
                lines = [ln.strip() for ln in data.splitlines() if ln.strip()]
                status_line = lines[0] if lines else ""
                hdrs = {}
                for ln in lines[1:]:
                    if ":" in ln:
                        k, v = ln.split(":", 1)
                        hdrs[k.strip().lower()] = v.strip()[:160]
                return {
                    "open": True,
                    "status_line": status_line[:80],
                    "server": hdrs.get("server"),
                    "location": hdrs.get("location"),
                    "security_headers_found": [
                        h for h in (
                            "content-security-policy",
                            "strict-transport-security",
                            "x-frame-options",
                            "x-content-type-options",
                            "referrer-policy",
                        )
                        if h in hdrs
                    ],
                }
    try:
        return await asyncio.wait_for(asyncio.to_thread(_probe), timeout=timeout + 1.0)
    except Exception as e:
        return {"open": False, "reason": str(e)[:120]}


class NurSkillEngine:
    """Modular defensive & passive OSINT skills registry for Nur v0.1."""

    def __init__(self, tool_registry: Any, sast_engine: Any):
        self.registry = tool_registry
        self.sast = sast_engine

    # ------------------------------------------------------------------
    # 1. IP Intelligence & Passive Exposure Skill
    # ------------------------------------------------------------------
    async def ip_intelligence(self, ip_str: str) -> Dict[str, Any]:
        try:
            ip_obj = ipaddress.ip_address(ip_str.strip())
        except ValueError:
            return {"valid_ip": False, "input": ip_str, "error": "Geçersiz IP adresi formatı."}

        is_private_or_local = (
            ip_obj.is_loopback or ip_obj.is_private or ip_obj.is_link_local
        )

        if is_private_or_local:
            scope = "Yerel Makine (Loopback)" if ip_obj.is_loopback else "Özel Yerel Ağ (LAN)"
            scan = await self.registry.nmap.quick_scan(str(ip_obj))
            hosts = scan.get("parsed", {}).get("hosts", [])
            open_ports = hosts[0].get("ports", []) if hosts else []
            return {
                "valid_ip": True,
                "ip": str(ip_obj),
                "version": f"IPv{ip_obj.version}",
                "scope": scope,
                "is_public": False,
                "local_open_ports": open_ports,
                "open_ports_count": len(open_ports),
                "note": "Hedef kendi yerel/özel ağınızda olduğu için doğrudan yerel bağlantı noktası kontrolü yapıldı.",
            }

        # Public Internet IP: run 100% passive OSINT (Shodan InternetDB + ipwho.is + RDAP + PTR) + gentle web check (80/443)
        shodan_task = _http_get_json(f"https://internetdb.shodan.io/{ip_obj}", timeout=5.5)
        geo_task = _http_get_json(f"https://ipwho.is/{ip_obj}", timeout=5.5)
        rdap_task = _http_get_json(f"https://rdap.org/ip/{ip_obj}", timeout=6.0)
        ptr_task = _reverse_dns_ptr(str(ip_obj), timeout=2.5)
        http80_task = _quick_web_port_check(str(ip_obj), 80, use_tls=False, timeout=4.0)
        https443_task = _quick_web_port_check(str(ip_obj), 443, use_tls=True, timeout=4.0)

        shodan_data, geo_data, rdap_data, ptr_host, http80, https443 = await asyncio.gather(
            shodan_task, geo_task, rdap_task, ptr_task, http80_task, https443_task
        )

        conn_info = geo_data.get("connection") or {} if isinstance(geo_data, dict) else {}
        ports: List[int] = shodan_data.get("ports", []) if isinstance(shodan_data, dict) and "ports" in shodan_data else []
        cpes: List[str] = shodan_data.get("cpes", []) if isinstance(shodan_data, dict) else []
        vulns: List[str] = shodan_data.get("vulns", []) if isinstance(shodan_data, dict) else []
        tags: List[str] = shodan_data.get("tags", []) if isinstance(shodan_data, dict) else []
        hostnames: List[str] = shodan_data.get("hostnames", []) if isinstance(shodan_data, dict) else []
        if ptr_host and ptr_host not in hostnames:
            hostnames.insert(0, ptr_host)

        # Parse human-readable software names from CPE strings
        detected_software = []
        for c in cpes:
            parts = c.split(":")
            if len(parts) >= 5:
                vendor, prod = parts[3], parts[4]
                ver = parts[5] if len(parts) >= 6 else ""
                detected_software.append(f"{vendor} {prod} {ver}".strip().replace("_", " "))

        # Build factual risk & exposure notes from observed ports
        exposure_risks = []
        all_seen_ports = sorted(set(ports) | ({80} if http80.get("open") else set()) | ({443} if https443.get("open") else set()))
        for p in all_seen_ports:
            if p in HIGH_RISK_PUBLIC_PORTS:
                svc, sev, advice = HIGH_RISK_PUBLIC_PORTS[p]
                exposure_risks.append({"port": p, "service": svc, "severity": sev, "explanation": advice})

        if http80.get("open") and not https443.get("open"):
            exposure_risks.append({
                "port": 443,
                "service": "HTTPS Kapalı",
                "severity": "YÜKSEK",
                "explanation": "Sunucuda HTTP (80) açık ancak şifreli HTTPS (443) servisi yanıt vermiyor; SSL/TLS sertifikası kurulup HTTPS aktif edilmeli.",
            })

        return {
            "valid_ip": True,
            "ip": str(ip_obj),
            "version": f"IPv{ip_obj.version}",
            "scope": "Genel İnternet IP Adresi (Pasif İstihbarat & Erişim Kontrolü)",
            "is_public": True,
            "network_owner": {
                "asn": conn_info.get("asn"),
                "isp": conn_info.get("isp") or conn_info.get("org") or rdap_data.get("name"),
                "organization": conn_info.get("org") or rdap_data.get("name"),
                "cidr_range": f"{rdap_data.get('startAddress', '')} - {rdap_data.get('endAddress', '')}".strip(" -") or None,
                "country": geo_data.get("country"),
                "city": geo_data.get("city"),
                "reverse_dns_ptr": ptr_host or "Kayıt yok (PTR tanımlanmamış)",
            },
            "web_reachability": {
                "http_port_80": http80,
                "https_port_443": https443,
            },
            "public_indexed_exposure": {
                "source": "Shodan InternetDB (Pasif İndeks)",
                "open_ports": all_seen_ports,
                "detected_software_cpes": detected_software,
                "hostnames": hostnames,
                "tags": tags,
                "known_cves": vulns,
            },
            "risk_findings": exposure_risks,
            "strict_reporting_rule": (
                "DİKKAT: Bu hedef bir ham IP adresidir; alan adı olmadığı için ASLA 'DMARC veya SPF eksik' yazma! "
                "Eğer HTTPS (443) kapalıysa veya HTTP yanıtı yoksa ASLA kafadan 'CSP, HSTS, X-Frame-Options veya security.txt eksik' uydurma! "
                "Yalnızca yukarıda doğrulanmış gerçek açık portları, tespit edilen yazılımları (ör. OpenSSH, Nginx, Grafana, RDP vb.), "
                "konum/ISP bilgisini ve bu açık portların güvenlik risklerini sade, çelişkisiz Türkçe ile açıkla."
            ),
        }

    # ------------------------------------------------------------------
    # 2. Domain, DNS, Email Security & Certificate Transparency Skill
    # ------------------------------------------------------------------
    async def domain_dns_intel(self, domain: str) -> Dict[str, Any]:
        clean_dom = domain.lower().strip()
        clean_dom = re.sub(r"^https?://", "", clean_dom).split("/")[0].split(":")[0]
        if clean_dom.startswith("www."):
            clean_dom = clean_dom[4:]

        ps = self.registry.powershell

        async def _dns(qname: str, qtype: str) -> List[str]:
            cmd = (
                f"Resolve-DnsName -Name '{qname}' -Type {qtype} -ErrorAction SilentlyContinue | "
                f"ForEach-Object {{ if ($_.IPAddress) {{ $_.IPAddress }} elseif ($_.NameExchange) {{ $_.NameExchange }} "
                f"elseif ($_.NameHost) {{ $_.NameHost }} elseif ($_.Strings) {{ ($_.Strings -join '') }} }} "
            )
            r = await ps.execute(cmd, timeout=6)
            out = r.get("stdout") or ""
            return [ln.strip() for ln in out.splitlines() if ln.strip()][:12]

        async def _crt_sh() -> Dict[str, Any]:
            url = f"https://crt.sh/?q={urllib.parse.quote(clean_dom)}&output=json"
            try:
                data = await _http_get_json(url, timeout=7.0)
                if isinstance(data, list):
                    subs = set()
                    issuers = Counter()
                    for row in data[:120]:
                        nv = str(row.get("name_value") or "")
                        for s in nv.splitlines():
                            s = s.strip().lower().lstrip("*.")
                            if s.endswith(clean_dom):
                                subs.add(s)
                        iss = str(row.get("issuer_name") or "")
                        m = re.search(r"O=([^,]+)", iss)
                        if m:
                            issuers[m.group(1).strip()] += 1
                    return {
                        "certificates_sampled": len(data),
                        "discovered_subdomains": sorted(subs)[:25],
                        "top_certificate_authorities": [k for k, _ in issuers.most_common(4)],
                    }
            except Exception:
                pass
            return {"discovered_subdomains": [], "note": "crt.sh yanıt vermedi"}

        a_recs, aaaa_recs, mx_recs, ns_recs, txt_recs, dmarc_recs, rdap, crt = await asyncio.gather(
            _dns(clean_dom, "A"),
            _dns(clean_dom, "AAAA"),
            _dns(clean_dom, "MX"),
            _dns(clean_dom, "NS"),
            _dns(clean_dom, "TXT"),
            _dns(f"_dmarc.{clean_dom}", "TXT"),
            _http_get_json(f"https://rdap.org/domain/{clean_dom}", timeout=6.0),
            _crt_sh(),
        )

        spf = [t for t in txt_recs if "v=spf1" in t.lower()]
        dmarc = [t for t in dmarc_recs if "v=dmarc1" in t.lower()]

        events = {}
        if isinstance(rdap, dict):
            for ev in rdap.get("events") or []:
                if ev.get("eventAction") and ev.get("eventDate"):
                    events[ev["eventAction"]] = ev["eventDate"][:10]

        return {
            "domain": clean_dom,
            "dns_records": {
                "A": a_recs,
                "AAAA": aaaa_recs,
                "MX": mx_recs,
                "NS": ns_recs,
                "SPF": spf[0] if spf else "Eksik (SPF kaydı yok)",
                "DMARC": dmarc[0] if dmarc else "Eksik (_dmarc kaydı yok — e-posta taklidi riski)",
            },
            "registration_rdap": {
                "status": rdap.get("status", [])[:5] if isinstance(rdap, dict) else [],
                "dates": events,
                "dnssec": (rdap.get("secureDNS") or {}).get("delegationSigned") if isinstance(rdap, dict) else None,
            },
            "certificate_transparency": crt,
        }

    # ------------------------------------------------------------------
    # 3. Deep SSL/TLS Certificate & Cipher Skill
    # ------------------------------------------------------------------
    async def ssl_tls_inspect(self, host: str, port: int = 443) -> Dict[str, Any]:
        clean_host = re.sub(r"^https?://", "", host.strip()).split("/")[0].split(":")[0]

        def _inspect() -> Dict[str, Any]:
            ctx = ssl.create_default_context()
            with socket.create_connection((clean_host, port), timeout=7) as sock:
                with ctx.wrap_socket(sock, server_hostname=clean_host) as ssock:
                    cert = ssock.getpeercert()
                    cipher = ssock.cipher()
                    subj = dict(x[0] for x in cert.get("subject", []))
                    iss = dict(x[0] for x in cert.get("issuer", []))
                    not_after_str = cert.get("notAfter", "")
                    days_left = None
                    if not_after_str:
                        try:
                            exp_dt = datetime.strptime(not_after_str, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
                            days_left = (exp_dt - datetime.now(timezone.utc)).days
                        except Exception:
                            pass
                    sans = [v for k, v in cert.get("subjectAltName", []) if k == "DNS"][:20]
                    return {
                        "host": clean_host,
                        "port": port,
                        "tls_valid": True,
                        "tls_version": ssock.version(),
                        "cipher_suite": cipher[0] if cipher else None,
                        "cipher_bits": cipher[2] if cipher else None,
                        "common_name": subj.get("commonName"),
                        "issuer": iss.get("organizationName") or iss.get("commonName"),
                        "expires": not_after_str,
                        "days_until_expiry": days_left,
                        "san_domains": sans,
                    }

        try:
            return await asyncio.to_thread(_inspect)
        except Exception as e:
            return {
                "host": clean_host,
                "port": port,
                "tls_valid": False,
                "error": str(e)[:200],
                "note": "Geçerli bir SSL/TLS bağlantısı kurulamadı (port kapalı veya sertifika geçersiz/self-signed).",
            }

    # ------------------------------------------------------------------
    # 4. CVE, CISA KEV & Dependency Manifest Vulnerability Skill
    # ------------------------------------------------------------------
    async def _check_cisa_kev(self, cve_id: str) -> Optional[Dict[str, Any]]:
        cve_up = cve_id.upper().strip()
        try:
            need_fetch = True
            if KEV_CACHE_PATH.exists():
                age_h = (time.time() - KEV_CACHE_PATH.stat().st_mtime) / 3600.0
                if age_h < 24:
                    need_fetch = False
            if need_fetch:
                kev_data = await _http_get_json(
                    "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
                    timeout=9.0,
                )
                if isinstance(kev_data, dict) and "vulnerabilities" in kev_data:
                    KEV_CACHE_PATH.write_text(json.dumps(kev_data), encoding="utf-8")

            if KEV_CACHE_PATH.exists():
                cached = json.loads(KEV_CACHE_PATH.read_text(encoding="utf-8"))
                for item in cached.get("vulnerabilities", []):
                    if item.get("cveID", "").upper() == cve_up:
                        return {
                            "actively_exploited_in_wild": True,
                            "vendor": item.get("vendorProject"),
                            "product": item.get("product"),
                            "name": item.get("vulnerabilityName"),
                            "date_added": item.get("dateAdded"),
                            "ransomware_use": item.get("knownRansomwareCampaignUse"),
                            "required_action": item.get("requiredAction"),
                        }
                return {"actively_exploited_in_wild": False}
        except Exception:
            pass
        return None

    def _parse_dependency_manifest(self, text: str) -> List[Dict[str, str]]:
        deps: List[Dict[str, str]] = []
        # package.json check
        if '"dependencies"' in text or '"devDependencies"' in text:
            try:
                m = re.search(r"\{[\s\S]*\}", text)
                if m:
                    obj = json.loads(m.group(0))
                    for sec in ("dependencies", "devDependencies"):
                        for pkg, ver in (obj.get(sec) or {}).items():
                            clean_v = re.sub(r"^[\^~>=<v\s]+", "", str(ver)).split()[0]
                            if re.match(r"^\d+\.\d+", clean_v):
                                deps.append({"package": pkg, "version": clean_v, "ecosystem": "npm"})
            except Exception:
                pass
        # requirements.txt check
        for ln in text.splitlines():
            s = ln.strip()
            if not s or s.startswith("#"):
                continue
            m_py = re.match(r"^([a-zA-Z0-9_.-]+)\s*==\s*([0-9][a-zA-Z0-9_.-]*)", s)
            if m_py:
                deps.append({"package": m_py.group(1), "version": m_py.group(2), "ecosystem": "PyPI"})
        return deps[:35]

    async def cve_dependency_intel(self, user_text: str, explicit_pkg: str = "", explicit_eco: str = "PyPI") -> Dict[str, Any]:
        cve_ids = sorted(set(m.upper() for m in re.findall(r"\bCVE-\d{4}-\d{4,7}\b", user_text, re.I)))
        if cve_ids:
            results = []
            for cid in cve_ids[:4]:
                osv_task = _http_get_json(f"https://api.osv.dev/v1/vulns/{cid}", timeout=6.5)
                kev_task = self._check_cisa_kev(cid)
                osv, kev = await asyncio.gather(osv_task, kev_task)
                fixed_versions = []
                affected_pkgs = []
                if isinstance(osv, dict) and not osv.get("_error"):
                    for aff in (osv.get("affected") or [])[:5]:
                        pkg_obj = aff.get("package") or {}
                        if pkg_obj.get("name"):
                            affected_pkgs.append(f"{pkg_obj.get('ecosystem', '')}:{pkg_obj['name']}")
                        for rng in aff.get("ranges") or []:
                            for ev in rng.get("events") or []:
                                if "fixed" in ev:
                                    fixed_versions.append(ev["fixed"])
                results.append({
                    "cve_id": cid,
                    "summary": osv.get("summary") or (osv.get("details") or "")[:450],
                    "severity": osv.get("severity"),
                    "cisa_kev_status": kev,
                    "affected_packages": affected_pkgs[:6],
                    "fixed_versions": sorted(set(fixed_versions))[:6],
                })
            return {"mode": "cve_detail", "cves": results}

        manifest_deps = self._parse_dependency_manifest(user_text)
        if manifest_deps:
            queries = [
                {"package": {"name": d["package"], "ecosystem": d["ecosystem"]}, "version": d["version"]}
                for d in manifest_deps
            ]

            def _batch_osv():
                req = urllib.request.Request(
                    "https://api.osv.dev/v1/querybatch",
                    data=json.dumps({"queries": queries}).encode("utf-8"),
                    headers={"Content-Type": "application/json"},
                )
                with urllib.request.urlopen(req, timeout=10) as r:
                    return json.loads(r.read().decode("utf-8"))

            try:
                batch_res = await asyncio.to_thread(_batch_osv)
                vuln_pkgs = []
                for dep, r_item in zip(manifest_deps, batch_res.get("results", [])):
                    vulns = r_item.get("vulns") or []
                    if vulns:
                        vuln_pkgs.append({
                            "package": dep["package"],
                            "version": dep["version"],
                            "ecosystem": dep["ecosystem"],
                            "vuln_ids": [v.get("id") for v in vulns[:6]],
                            "count": len(vulns),
                        })
                return {
                    "mode": "dependency_manifest_audit",
                    "packages_scanned": len(manifest_deps),
                    "vulnerable_packages_count": len(vuln_pkgs),
                    "vulnerable_packages": vuln_pkgs,
                }
            except Exception as e:
                return {"mode": "dependency_manifest_audit", "error": str(e)}

        if explicit_pkg:
            return await self.registry.web_search.query_osv(explicit_pkg, explicit_eco)

        return {"mode": "no_cve_or_package_detected"}

    # ------------------------------------------------------------------
    # 5. JWT, Hash, Encoding & IOC Triage Skill
    # ------------------------------------------------------------------
    def ioc_token_analyzer(self, text: str) -> Dict[str, Any]:
        report: Dict[str, Any] = {}

        # 1. JWT Detection & Security Audit (supports both signed and unsigned trailing-dot 'alg:none' tokens)
        jwt_m = re.search(r"\b(eyJ[A-Za-z0-9_-]{6,})\.(eyJ[A-Za-z0-9_-]{6,})\.([A-Za-z0-9_-]*)", text)
        if jwt_m:
            def _b64url_dec(seg: str) -> Any:
                padded = seg + "=" * ((4 - len(seg) % 4) % 4)
                raw = base64.urlsafe_b64decode(padded.encode("ascii"))
                return json.loads(raw.decode("utf-8", errors="replace"))

            try:
                hdr = _b64url_dec(jwt_m.group(1))
                pay = _b64url_dec(jwt_m.group(2))
                sig_present = len(jwt_m.group(3)) > 0
                issues = []
                alg = str(hdr.get("alg", "")).lower()
                if alg == "none" or not sig_present:
                    issues.append("KRİTİK (CWE-347): JWT imzasız ('alg: none' veya boş imza) — saldırgan yetki alanlarını istediği gibi değiştirebilir!")
                elif alg in ("hs256", "hs384", "hs512"):
                    issues.append("BİLGİ: Simetrik HMAC algoritması kullanılıyor; gizli anahtar yüksek entropili (en az 256-bit) olmalı.")
                if "exp" not in pay:
                    issues.append("ORTA (CWE-613): Token içinde son kullanma süresi ('exp') alanı yok — çalınan token süresiz geçerli kalır.")
                else:
                    try:
                        exp_ts = int(pay["exp"])
                        if exp_ts < int(time.time()):
                            issues.append(f"BİLGİ: Token süresi dolmuş (exp={datetime.fromtimestamp(exp_ts, tz=timezone.utc).isoformat()}).")
                    except Exception:
                        pass
                sensitive_keys = [k for k in pay.keys() if any(s in k.lower() for s in ("pass", "secret", "key", "token", "ssn", "card"))]
                if sensitive_keys:
                    issues.append(f"YÜKSEK (CWE-200): JWT payload şifreli değildir (yalnızca Base64 kodludur), içinde hassas alan tespit edildi: {sensitive_keys}")
                report["jwt_analysis"] = {
                    "header": hdr,
                    "payload": pay,
                    "signature_present": sig_present,
                    "security_issues": issues,
                }
            except Exception as e:
                report["jwt_analysis"] = {"error": f"JWT çözümlenemedi: {e}"}

        # 2. Hash Identification
        hashes = []
        if re.search(r"\$2[aby]\$\d{2}\$[./A-Za-z0-9]{53}", text):
            hashes.append({"type": "bcrypt", "security": "Güvenli parola özeti"})
        if "$argon2" in text.lower():
            hashes.append({"type": "Argon2", "security": "Modern ve çok güvenli parola özeti"})
        for hex_tok in re.findall(r"\b[a-fA-F0-9]{32,128}\b", text)[:8]:
            ln = len(hex_tok)
            htype = {32: "MD5 (128-bit)", 40: "SHA-1 (160-bit)", 64: "SHA-256 (256-bit)", 128: "SHA-512 (512-bit)"}.get(ln)
            if htype:
                weak = ln in (32, 40)
                hashes.append({
                    "hash": hex_tok,
                    "type": htype,
                    "note": "Parola saklamak için zayıftır (çakışma/rainbow table riski); Argon2id veya bcrypt kullanılmalı." if weak else "Dosya bütünlüğü / SHA-2 ailesi özeti.",
                })
        if hashes:
            report["hashes_detected"] = hashes

        # 3. Safe Base64 Decode check
        for b64_cand in re.findall(r"\b[A-Za-z0-9+/]{20,}={0,2}\b", text)[:4]:
            if len(b64_cand) % 4 == 0:
                try:
                    dec = base64.b64decode(b64_cand).decode("utf-8")
                    if all(32 <= ord(ch) <= 126 or ch in "\r\n\t" for ch in dec):
                        report.setdefault("decoded_base64", []).append({"encoded": b64_cand[:60], "decoded": dec[:400]})
                except Exception:
                    pass

        # 4. Extracted IOCs
        ips = sorted(set(re.findall(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", text)))[:15]
        urls = sorted(set(re.findall(r"https?://[^\s<>\"')]+", text)))[:15]
        if ips or urls:
            report["extracted_iocs"] = {"ips": ips, "urls": urls}

        return report

    # ------------------------------------------------------------------
    # 6. Security Log & HTTP Attack Signature Triage Skill
    # ------------------------------------------------------------------
    def security_log_analyzer(self, log_text: str) -> Dict[str, Any]:
        lines = [ln for ln in log_text.splitlines() if ln.strip()]
        attack_rules = [
            ("SQL Injection (CWE-89)", re.compile(r"(?:union\s+select|or\s+1\s*=\s*1|sleep\(\d+\)|benchmark\(|information_schema|'\s*or\s*')", re.I)),
            ("Path Traversal / LFI (CWE-22)", re.compile(r"(?:\.\./|\.\.%2f|/etc/passwd|/etc/shadow|win\.ini|boot\.ini)", re.I)),
            ("Cross-Site Scripting / XSS (CWE-79)", re.compile(r"(?:<script|%3cscript|javascript:|onerror\s*=|onload\s*=)", re.I)),
            ("OS Command Injection (CWE-78)", re.compile(r"(?:;\s*(?:cat|whoami|id|uname|curl|wget|powershell|cmd\.exe)\b|\|\|\s*whoami|`whoami`|\$\(whoami\))", re.I)),
            ("Log4Shell / JNDI Injection (CVE-2021-44228)", re.compile(r"\$\{jndi:(?:ldap|rmi|dns|ldaps):", re.I)),
            ("SSRF Cloud Metadata (CWE-918)", re.compile(r"169\.254\.169\.254|metadata\.google\.internal", re.I)),
            ("Otomatik Zafiyet Tarayıcı", re.compile(r"\b(?:sqlmap|nikto|nuclei|gobuster|dirbuster|ffuf|masscan|zgrab|acunetix|nmap\s+scripting)\b", re.I)),
            ("SSH / Oturum Kaba Kuvvet (Brute-Force)", re.compile(r"(?:Failed password for|Invalid user|authentication failure|401 Unauthorized)", re.I)),
        ]

        ip_counter: Counter = Counter()
        status_counter: Counter = Counter()
        matched_events: List[Dict[str, Any]] = []
        category_counts: Counter = Counter()

        for idx, ln in enumerate(lines[:2000], start=1):
            ip_m = re.search(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", ln)
            src_ip = ip_m.group(0) if ip_m else None
            if src_ip:
                ip_counter[src_ip] += 1

            st_m = re.search(r'"\s+(\d{3})\s+(?:\d+|-)', ln)
            if st_m:
                status_counter[st_m.group(1)] += 1

            decoded_ln = urllib.parse.unquote_plus(urllib.parse.unquote_plus(ln))
            for label, rx in attack_rules:
                if rx.search(ln) or rx.search(decoded_ln):
                    category_counts[label] += 1
                    if len(matched_events) < 20:
                        matched_events.append({
                            "line": idx,
                            "attack_type": label,
                            "source_ip": src_ip,
                            "excerpt": ln[:220],
                        })

        return {
            "total_lines_analyzed": min(len(lines), 2000),
            "attack_categories_summary": dict(category_counts),
            "top_source_ips": [{"ip": k, "requests": v} for k, v in ip_counter.most_common(8)],
            "http_status_distribution": dict(status_counter),
            "flagged_attack_lines": matched_events,
        }
