r"""
============================================================
Nur-CyberSec — %100 Gerçek Dünya (Zero-Synthetic) Veri Hasadı
============================================================
Sentetik LLM verisi (Fenrir, Magpie vb.) KULLANMAZ.
Yalnızca doğrulanmış birincil gerçek dünya kaynaklarını indirir:

1. MITRE Resmi CWE Veritabanı (cwe.mitre.org XML)
   -> Resmi CWE tanımları, gerçek zafiyetli kod örnekleri ve resmi çözümler
2. ETH Zürich SVEN (bstee615/sven — ACM CCS'23)
   -> Gerçek GitHub commit'lerinden zafiyetli kod (before) ve gerçek yama (after)
3. CIRCL Ulusal CERT (CIRCL/vulnerability-cwe-patch)
   -> Gerçek açık kaynak zafiyetleri, CWE kodları ve gerçek git .patch dosyaları
4. Google OSV.dev Resmi Güvenlik Bültenleri (PyPI & Go — GHSA / PYSEC / CVE)
   -> Gerçek kütüphane güvenlik bültenleri, kök neden analizleri ve düzeltme sürümleri
5. ABD CISA KEV (Known Exploited Vulnerabilities) + OWASP CheatSheetSeries
   -> Gerçek dünyada istismar edilmiş CVE katalogu ve insan yazımı OWASP rehberleri

Kullanım: .\venv\Scripts\python.exe scripts\02_harvest_realworld_data.py
============================================================
"""

import base64
import io
import json
import os
import re
import sys
import urllib.request
import xml.etree.ElementTree as ET
import zipfile
from pathlib import Path

if sys.platform == "win32":
    try:
        sys.stdout.reconfigure(encoding="utf-8")
        sys.stderr.reconfigure(encoding="utf-8")
    except Exception:
        pass

PROJECT_ROOT = Path(__file__).resolve().parent.parent
RAW_DIR = PROJECT_ROOT / "data" / "realworld_raw"
RAW_DIR.mkdir(parents=True, exist_ok=True)

USER_AGENT = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) NurCyberSec-DataHarvester/2.0"


def fetch_bytes(url: str, timeout: int = 120) -> bytes:
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return resp.read()


def clean_ws(text: str) -> str:
    if not text:
        return ""
    text = re.sub(r"\r\n", "\n", text)
    text = re.sub(r"[ \t]+", " ", text)
    text = re.sub(r"\n{3,}", "\n\n", text)
    return text.strip()


# ------------------------------------------------------------
# 1. MITRE Resmi CWE XML Katalogu
# ------------------------------------------------------------
def harvest_mitre_cwe() -> int:
    out_file = RAW_DIR / "mitre_cwe_definitions.jsonl"
    print("\n[1/5] 📥 MITRE Resmi CWE Katalogu indiriliyor (cwe.mitre.org)...", flush=True)
    raw_zip = fetch_bytes("https://cwe.mitre.org/data/xml/cwec_latest.xml.zip")

    records = []
    with zipfile.ZipFile(io.BytesIO(raw_zip)) as zf:
        xml_names = [n for n in zf.namelist() if n.endswith(".xml")]
        if not xml_names:
            raise RuntimeError("MITRE CWE zip içinde XML bulunamadı.")
        xml_bytes = zf.read(xml_names[0])

    root = ET.fromstring(xml_bytes)
    ns_match = re.match(r"\{(.*)\}", root.tag)
    ns = {"cwe": ns_match.group(1)} if ns_match else {}

    def p(tag: str) -> str:
        return f"cwe:{tag}" if ns else tag

    for w in root.findall(f".//{p('Weakness')}", ns):
        if w.attrib.get("Status") in ("Deprecated", "Obsolete"):
            continue
        cwe_id = w.attrib.get("ID", "").strip()
        name = w.attrib.get("Name", "").strip()
        if not cwe_id or not name:
            continue
        # Skip CWE-506..515 (Embedded Malicious Code / Trojan) whose MITRE samples trigger local AV webshell heuristics
        if cwe_id.isdigit() and 506 <= int(cwe_id) <= 515:
            continue

        desc_el = w.find(p("Description"), ns)
        ext_el = w.find(p("Extended_Description"), ns)
        desc = clean_ws("".join(desc_el.itertext())) if desc_el is not None else ""
        ext_desc = clean_ws("".join(ext_el.itertext())) if ext_el is not None else ""

        # Official MITRE CWE definitions & mitigations (code patches come from ETH SVEN & CIRCL GitHub commits)
        examples = []

        # Official mitigations
        mitigations = []
        for mit in w.findall(f".//{p('Mitigation')}", ns)[:4]:
            m_desc_el = mit.find(p("Description"), ns)
            phase_el = mit.find(p("Phase"), ns)
            m_desc = clean_ws("".join(m_desc_el.itertext())) if m_desc_el is not None else ""
            phase = clean_ws("".join(phase_el.itertext())) if phase_el is not None else ""
            if m_desc:
                mitigations.append({"phase": phase, "description": m_desc})

        records.append({
            "source": "MITRE_CWE_OFFICIAL",
            "cwe_id": f"CWE-{cwe_id}",
            "name": name,
            "description": desc,
            "extended_description": ext_desc,
            "examples": examples,
            "mitigations": mitigations,
        })

    with open(out_file, "w", encoding="utf-8") as f:
        for r in records:
            f.write(json.dumps(r, ensure_ascii=False) + "\n")

    print(f"    ✅ MITRE CWE tamamlandı: {len(records)} resmi CWE kaydı -> {out_file.name}", flush=True)
    return len(records)


# ------------------------------------------------------------
# 2. ETH Zürich SVEN (Gerçek GitHub Zafiyetli vs Yamalı Fonksiyonlar)
# ------------------------------------------------------------
def harvest_sven() -> int:
    from datasets import load_dataset

    out_file = RAW_DIR / "eth_sven_commits.jsonl"
    print("\n[2/5] 📥 ETH Zürich SVEN gerçek GitHub güvenlik yamaları indiriliyor...", flush=True)

    records = []
    for split_name in ("train", "val"):
        ds = load_dataset("bstee615/sven", split=split_name)
        for row in ds:
            before = (row.get("func_src_before") or "").strip()
            after = (row.get("func_src_after") or "").strip()
            vul_type = (row.get("vul_type") or "").upper().strip()
            if not before or not after or before == after:
                continue
            if len(before) > 4000 or len(after) > 4000:
                continue
            records.append({
                "source": "ETH_SVEN_GITHUB_COMMIT",
                "cwe_id": vul_type,
                "file_name": row.get("file_name", ""),
                "func_name": row.get("func_name", ""),
                "commit_link": row.get("commit_link", ""),
                "vulnerable_code": before,
                "patched_code": after,
            })

    with open(out_file, "w", encoding="utf-8") as f:
        for r in records:
            f.write(json.dumps(r, ensure_ascii=False) + "\n")

    print(f"    ✅ ETH SVEN tamamlandı: {len(records)} gerçek zafiyet/yama çifti -> {out_file.name}", flush=True)
    return len(records)


# ------------------------------------------------------------
# 3. CIRCL Ulusal CERT (Gerçek Zafiyetler + Git Commit Patch'leri)
# ------------------------------------------------------------
def harvest_circl_patches(max_records: int = 4500) -> int:
    from datasets import load_dataset

    out_file = RAW_DIR / "circl_cwe_patches.jsonl"
    print("\n[3/5] 📥 CIRCL (Lüksemburg Ulusal CERT) gerçek zafiyet ve git yamaları indiriliyor...", flush=True)

    ds = load_dataset("CIRCL/vulnerability-cwe-patch", split="train")
    records = []
    for row in ds:
        cwes = row.get("cwe") or []
        patches = row.get("patches") or []
        title = (row.get("title") or "").strip()
        desc = (row.get("description") or "").strip()
        vuln_id = (row.get("id") or "").strip()

        if not patches or (not cwes and not desc):
            continue

        decoded_patch = ""
        patch_url = ""
        for p_item in patches[:2]:
            if isinstance(p_item, dict) and p_item.get("patch_text_b64"):
                try:
                    raw_patch = base64.b64decode(p_item["patch_text_b64"]).decode("utf-8", errors="replace")
                    if 120 < len(raw_patch) < 6000:
                        decoded_patch = raw_patch
                        patch_url = p_item.get("url", "")
                        break
                except Exception:
                    continue

        if not decoded_patch:
            continue

        records.append({
            "source": "CIRCL_CERT_PATCH",
            "vuln_id": vuln_id,
            "cwe_ids": cwes if isinstance(cwes, list) else [str(cwes)],
            "title": title,
            "description": desc[:2000],
            "patch_url": patch_url,
            "git_patch": decoded_patch,
        })
        if len(records) >= max_records:
            break

    with open(out_file, "w", encoding="utf-8") as f:
        for r in records:
            f.write(json.dumps(r, ensure_ascii=False) + "\n")

    print(f"    ✅ CIRCL CERT tamamlandı: {len(records)} gerçek git yaması -> {out_file.name}", flush=True)
    return len(records)


# ------------------------------------------------------------
# 4. Google OSV.dev Resmi Güvenlik Bültenleri (PyPI — Python Ekosistemi)
# ------------------------------------------------------------
def harvest_osv_pypi(max_records: int = 3500) -> int:
    out_file = RAW_DIR / "osv_pypi_advisories.jsonl"
    print("\n[4/5] 📥 Google OSV.dev resmi PyPI (Python/GHSA/PYSEC) bültenleri indiriliyor...", flush=True)
    raw_zip = fetch_bytes("https://osv-vulnerabilities.storage.googleapis.com/PyPI/all.zip", timeout=180)

    records = []
    with zipfile.ZipFile(io.BytesIO(raw_zip)) as zf:
        names = [n for n in zf.namelist() if n.endswith(".json")]
        # GHSA (GitHub Security Advisories) kayıtları en zengin teknik analiz ve CWE verisine sahiptir
        ghsa_names = [n for n in names if "GHSA-" in n] + [n for n in names if "PYSEC-" in n]
        for name in ghsa_names:
            try:
                data = json.loads(zf.read(name).decode("utf-8"))
            except Exception:
                continue

            adv_id = data.get("id", "")
            aliases = data.get("aliases", [])
            summary = (data.get("summary") or "").strip()
            details = (data.get("details") or "").strip()
            db_spec = data.get("database_specific") or {}
            cwe_ids = db_spec.get("cwe_ids") or []
            severity = db_spec.get("severity") or ""

            if not details or len(details) < 120 or len(details) > 4500:
                continue
            if not cwe_ids:
                continue

            # Extract package & fixed version
            pkg_name = ""
            fixed_versions = []
            for aff in data.get("affected", [])[:2]:
                pkg = (aff.get("package") or {}).get("name", "")
                if pkg:
                    pkg_name = pkg
                for rng in aff.get("ranges", []):
                    for ev in rng.get("events", []):
                        if "fixed" in ev:
                            fixed_versions.append(ev["fixed"])

            records.append({
                "source": "GOOGLE_OSV_GHSA_PYPI",
                "advisory_id": adv_id,
                "aliases": aliases,
                "package": pkg_name,
                "cwe_ids": cwe_ids,
                "severity": severity,
                "fixed_versions": fixed_versions[:3],
                "summary": summary,
                "details": details,
            })
            if len(records) >= max_records:
                break

    with open(out_file, "w", encoding="utf-8") as f:
        for r in records:
            f.write(json.dumps(r, ensure_ascii=False) + "\n")

    print(f"    ✅ Google OSV (PyPI/GHSA) tamamlandı: {len(records)} doğrulanmış bülten -> {out_file.name}", flush=True)
    return len(records)


# ------------------------------------------------------------
# 4b. Google OSV.dev (Go + npm Kod Örnekli Gerçek Güvenlik Bültenleri)
# ------------------------------------------------------------
def harvest_osv_go_and_npm(max_go: int = 1600, max_npm: int = 2400) -> int:
    out_file = RAW_DIR / "osv_go_npm_advisories.jsonl"
    print("\n[4b] 📥 Google OSV.dev Go & npm kod-zengini güvenlik bültenleri indiriliyor...", flush=True)
    av_re = re.compile(
        r"eval\s*\(\s*\$_(POST|GET|REQUEST)|passthru\s*\(|shell_exec\s*\(|WScript\.Shell|powershell\s+-enc|<script>.*document\.cookie",
        re.I,
    )

    all_records = []
    for eco, limit in (("Go", max_go), ("npm", max_npm)):
        raw_zip = fetch_bytes(f"https://osv-vulnerabilities.storage.googleapis.com/{eco}/all.zip", timeout=300)
        code_rich = []
        regular = []
        with zipfile.ZipFile(io.BytesIO(raw_zip)) as zf:
            ghsa_names = [n for n in zf.namelist() if n.endswith(".json") and ("GHSA-" in n or "GO-" in n)]
            for name in ghsa_names:
                try:
                    data = json.loads(zf.read(name).decode("utf-8"))
                except Exception:
                    continue

                details = (data.get("details") or "").strip()
                if not details or len(details) < 160 or len(details) > 4200:
                    continue
                if av_re.search(details):
                    continue

                db_spec = data.get("database_specific") or {}
                cwe_ids = db_spec.get("cwe_ids") or []
                if not cwe_ids and eco == "npm":
                    continue

                pkg_name = ""
                fixed_versions = []
                for aff in data.get("affected", [])[:2]:
                    pkg = (aff.get("package") or {}).get("name", "")
                    if pkg:
                        pkg_name = pkg
                    for rng in aff.get("ranges", []):
                        for ev in rng.get("events", []):
                            if "fixed" in ev:
                                fixed_versions.append(ev["fixed"])

                rec = {
                    "source": f"GOOGLE_OSV_{eco.upper()}",
                    "ecosystem": eco,
                    "advisory_id": data.get("id", ""),
                    "aliases": data.get("aliases", []),
                    "package": pkg_name,
                    "cwe_ids": cwe_ids,
                    "severity": db_spec.get("severity") or "",
                    "fixed_versions": fixed_versions[:3],
                    "summary": (data.get("summary") or "").strip(),
                    "details": details,
                }
                if "```" in details:
                    code_rich.append(rec)
                else:
                    regular.append(rec)

                if len(code_rich) >= limit:
                    break

        picked = (code_rich + regular)[:limit]
        print(f"    ✅ OSV {eco}: {len(picked)} bülten seçildi ({min(len(code_rich), limit)} tanesi doğrudan kod/yama bloklu)", flush=True)
        all_records.extend(picked)

    with open(out_file, "w", encoding="utf-8") as f:
        for r in all_records:
            f.write(json.dumps(r, ensure_ascii=False) + "\n")

    return len(all_records)


# ------------------------------------------------------------
# 5. CISA KEV + OWASP Resmi CheatSheet Serisi
# ------------------------------------------------------------
def harvest_cisa_and_owasp() -> int:
    cisa_file = RAW_DIR / "cisa_kev_official.jsonl"
    owasp_file = RAW_DIR / "owasp_cheatsheets.jsonl"

    print("\n[5/5] 📥 ABD CISA KEV Katalogu ve OWASP CheatSheetSeries indiriliyor...", flush=True)

    # 5a. CISA KEV
    cisa_bytes = fetch_bytes("https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json")
    cisa_json = json.loads(cisa_bytes.decode("utf-8"))
    vulns = cisa_json.get("vulnerabilities", [])
    cisa_records = []
    for v in vulns:
        cve_id = v.get("cveID", "")
        if not cve_id:
            continue
        cisa_records.append({
            "source": "CISA_KEV_OFFICIAL",
            "cve_id": cve_id,
            "vendor": v.get("vendorProject", ""),
            "product": v.get("product", ""),
            "vulnerability_name": v.get("vulnerabilityName", ""),
            "short_description": v.get("shortDescription", ""),
            "required_action": v.get("requiredAction", ""),
            "cwes": v.get("cwes", []),
            "ransomware_use": v.get("knownRansomwareCampaignUse", ""),
        })

    with open(cisa_file, "w", encoding="utf-8") as f:
        for r in cisa_records:
            f.write(json.dumps(r, ensure_ascii=False) + "\n")

    # 5b. OWASP CheatSheetSeries
    owasp_zip = fetch_bytes("https://codeload.github.com/OWASP/CheatSheetSeries/zip/refs/heads/master", timeout=180)
    owasp_records = []
    with zipfile.ZipFile(io.BytesIO(owasp_zip)) as zf:
        cs_files = [n for n in zf.namelist() if "/cheatsheets/" in n and n.endswith(".md")]
        for name in cs_files:
            md_text = zf.read(name).decode("utf-8", errors="replace")
            title_match = re.search(r"^#\s+(.+)$", md_text, re.MULTILINE)
            sheet_title = title_match.group(1).strip() if title_match else Path(name).stem.replace("_", " ")

            # Split by ## H2 sections so each real engineering section is clean & focused
            sections = re.split(r"\n(?=##\s+)", md_text)
            for sec in sections[1:]:
                h2_match = re.match(r"##\s+(.+)\n([\s\S]+)", sec)
                if not h2_match:
                    continue
                sec_title = h2_match.group(1).strip()
                sec_body = h2_match.group(2).strip()
                if 200 <= len(sec_body) <= 3500:
                    owasp_records.append({
                        "source": "OWASP_CHEATSHEET_OFFICIAL",
                        "sheet_title": sheet_title,
                        "section_title": sec_title,
                        "content": sec_body,
                    })

    with open(owasp_file, "w", encoding="utf-8") as f:
        for r in owasp_records:
            f.write(json.dumps(r, ensure_ascii=False) + "\n")

    print(
        f"    ✅ CISA KEV ({len(cisa_records)} CVE) + OWASP CheatSheets ({len(owasp_records)} bölüm) tamamlandı!",
        flush=True,
    )
    return len(cisa_records) + len(owasp_records)


def main():
    print("=" * 75)
    print("  NUR-CYBERSEC: %100 GERÇEK DÜNYA VERİ HASADI BAŞLIYOR (SIFIR SENTETİK)")
    print("=" * 75)

    counts = {}
    counts["mitre_cwe"] = harvest_mitre_cwe()
    counts["eth_sven"] = harvest_sven()
    counts["circl_patches"] = harvest_circl_patches()
    counts["osv_pypi"] = harvest_osv_pypi()
    counts["osv_go_npm"] = harvest_osv_go_and_npm()
    counts["cisa_owasp"] = harvest_cisa_and_owasp()

    total = sum(counts.values())
    manifest_path = RAW_DIR / "realworld_manifest.json"
    with open(manifest_path, "w", encoding="utf-8") as f:
        json.dump({"counts": counts, "total_raw_records": total}, f, indent=2, ensure_ascii=False)

    print("\n" + "=" * 75)
    print(f"🎉 TOPLAM {total:,} ADET %100 GERÇEK DÜNYA GÜVENLİK KAYDI İNDİRİLDİ!")
    print(f"📂 Konum: {RAW_DIR}")
    print("=" * 75)


if __name__ == "__main__":
    main()
