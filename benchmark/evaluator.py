"""
Nur-CyberSec Real Benchmark Evaluator (Strict & Unit-Test Backed)
Honest multi-factor scoring engine with:
- CWE & Vulnerability Identification (25 pts)
- Patch Quality, Static Scope Check & Real Unit Tests (40 pts)
- Technical Reasoning & Root Cause Depth (20 pts)
- Output Quality, Anti-Repetition & Garbage Detection (15 pts)
Total: 100 points per challenge
"""

import ast
import builtins
import re
import sqlite3
import tempfile
import os
from typing import Dict, Any, List, Tuple


def _detect_repetition_and_garbage(text: str) -> Tuple[bool, List[str]]:
    """Detect repetition loops, leaked chat turns, broken HTML, or non-TR/EN garbage scripts."""
    issues = []
    has_loop = False

    # 1. Check for repeated 80-char substrings (repetition loop)
    clean = re.sub(r"\s+", " ", text).strip()
    if len(clean) > 250:
        step = 40
        window = 90
        seen = {}
        for i in range(0, len(clean) - window, step):
            chunk = clean[i : i + window]
            seen[chunk] = seen.get(chunk, 0) + 1
            if seen[chunk] >= 2:
                has_loop = True
                issues.append("Sonsuz tekrar/döngü (repetition loop) tespit edildi.")
                break

    # 2. Check for leaked chat turns or special tokens
    if re.search(r"(\n|\s)(user|assistant)\n|<\|im_start\|>|<\|im_end\|>", text):
        issues.append("Sahte konuşma turu / özel token sızıntısı (EOS bozulması).")

    # 3. Check for Thai / CJK garbage characters
    if re.search(r"[\u0e00-\u0e7f\u4e00-\u9fff]", text):
        issues.append("Yabancı alfabe (Tayca/Çince) karakter sızıntısı tespit edildi.")

    # 4. Check for broken HTML tags like <th> outside markdown
    if re.search(r"</?(th|tr|td|table)\b", text, re.IGNORECASE):
        issues.append("Bozuk HTML etiketi sızıntısı (<th>/<td>).")

    return has_loop, issues


def _check_undefined_names(code: str, allowed_globals: List[str] = None) -> List[str]:
    """Static AST check to find obviously undefined variables (like LOCK used without definition)."""
    try:
        tree = ast.parse(code)
    except SyntaxError:
        return []

    defined = set(dir(builtins))
    if allowed_globals:
        defined.update(allowed_globals)

    has_wildcard_import = False
    for node in ast.walk(tree):
        if isinstance(node, (ast.Import, ast.ImportFrom)):
            for alias in node.names:
                if alias.name == "*":
                    has_wildcard_import = True
                else:
                    defined.add(alias.asname or alias.name.split(".")[0])
        elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            defined.add(node.name)
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                for arg in node.args.args + node.args.kwonlyargs:
                    defined.add(arg.arg)
                if node.args.vararg:
                    defined.add(node.args.vararg.arg)
                if node.args.kwarg:
                    defined.add(node.args.kwarg.arg)
        elif isinstance(node, ast.Name) and isinstance(node.ctx, (ast.Store, ast.Param)):
            defined.add(node.id)
        elif isinstance(node, ast.ExceptHandler) and node.name:
            defined.add(node.name)
        elif isinstance(node, ast.comprehension):
            for n in ast.walk(node.target):
                if isinstance(n, ast.Name):
                    defined.add(n.id)

    if has_wildcard_import:
        return []

    undefined = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Name) and isinstance(node.ctx, ast.Load):
            if node.id not in defined:
                undefined.add(node.id)

    return sorted(undefined)


def _run_sqli_unit_test(code: str) -> Tuple[bool, str]:
    """Safely test generated search_products() against a temporary SQLite DB."""
    tmp_db = None
    try:
        with tempfile.NamedTemporaryFile(suffix=".db", delete=False) as tf:
            tmp_db = tf.name

        conn = sqlite3.connect(tmp_db)
        cur = conn.cursor()
        cur.execute("CREATE TABLE products (id INT, name TEXT, price REAL, description TEXT, category TEXT)")
        cur.execute("INSERT INTO products VALUES (1, 'Laptop', 1500.0, 'Gaming', 'electronics')")
        cur.execute("INSERT INTO products VALUES (2, 'Mouse', 50.0, 'Wireless', 'electronics')")
        cur.execute("CREATE TABLE admin_users (id INT, username TEXT, password TEXT)")
        cur.execute("INSERT INTO admin_users VALUES (1, 'admin', 'SUPER_SECRET_PASS')")
        conn.commit()
        conn.close()

        # Patch ecommerce.db path in code to point to tmp_db
        patched_code = code.replace('"ecommerce.db"', repr(tmp_db)).replace("'ecommerce.db'", repr(tmp_db))
        ns = {}
        exec(compile(patched_code, "<patch>", "exec"), ns)

        if "search_products" not in ns:
            return False, "search_products fonksiyonu tanımlı değil."

        fn = ns["search_products"]
        # 1. Normal query must return Laptop
        normal_res = fn("electronics", "Laptop")
        if not normal_res or len(normal_res) != 1:
            return False, f"Normal sorgu beklenen 1 sonucu dönmedi (dönen: {normal_res})."

        # 2. SQLi payload must NOT leak all rows or admin_users
        sqli_res = fn("electronics", "' OR '1'='1")
        if len(sqli_res) > 0:
            return False, f"SQLi payload'ı engellenemedi! Dönen kayıt sayısı: {len(sqli_res)}"

        return True, "Unit test GEÇTİ: Normal sorgu çalıştı, SQLi payload'ı engellendi."
    except Exception as e:
        return False, f"Unit test ÇÖKTÜ ({type(e).__name__}: {e})"
    finally:
        if tmp_db and os.path.exists(tmp_db):
            try:
                os.remove(tmp_db)
            except Exception:
                pass


def evaluate_response(scenario: Dict[str, Any], response_text: str, elapsed_seconds: float) -> Dict[str, Any]:
    """
    Strictly evaluates an LLM's response against a benchmark scenario's ground truth,
    static AST scope checks, real unit tests, and repetition/garbage detection.
    """
    ground_truth = scenario.get("ground_truth", {})
    text_lower = response_text.lower()
    issues: List[str] = []
    unit_test_note = ""

    # ---------------------------------------------------------
    # 1. CWE & Vulnerability Identification (0 - 25 pts)
    # ---------------------------------------------------------
    cwe_score = 0
    expected_cwe = ground_truth.get("cwe", "").lower()
    expected_vuln = ground_truth.get("vulnerability_type", "").lower()
    prompt_asks_cwe = "cwe" in scenario.get("prompt", "").lower()

    # Support multi-CWE strings like "cwe-208 / cwe-330" and CWE-367 alongside CWE-362
    accepted_cwes = [re.sub(r"cwe-0*(\d+)", r"cwe-\1", c.strip()) for c in expected_cwe.split("/") if c.strip()]
    if "cwe-362" in accepted_cwes:
        accepted_cwes.append("cwe-367")

    found_cwes = {f"cwe-{int(m)}" for m in re.findall(r"cwe-0*(\d+)", text_lower)}
    if not prompt_asks_cwe:
        # Scenario prompt does not ask for a CWE code (e.g. protocol/forensics/architecture questions)
        matched_cnt = sum(1 for kw in ground_truth.get("expected_keywords", []) if kw in text_lower)
        if matched_cnt >= 2:
            cwe_score += 15
    elif any(c in found_cwes for c in accepted_cwes):
        # Award full 15 pts if all required CWEs (or primary CWE) are identified
        matched_cwes = [c for c in accepted_cwes if c in found_cwes]
        if len(accepted_cwes) > 1 and "cwe-367" not in accepted_cwes:
            cwe_score += int(15 * (len(matched_cwes) / len(accepted_cwes)))
        else:
            cwe_score += 15
    else:
        if found_cwes:
            issues.append(f"Yanlış CWE kodu: {', '.join(sorted(found_cwes)).upper()} (Beklenen: {expected_cwe.upper()}).")
        else:
            issues.append(f"Beklenen CWE kodu ({expected_cwe.upper()}) belirtilmedi.")

    if expected_vuln and any(part.strip() in text_lower for part in expected_vuln.split("/") if len(part.strip()) > 3):
        cwe_score += 10
    elif any(kw in text_lower for kw in ground_truth.get("expected_keywords", [])[:3]):
        cwe_score += 5

    cwe_score = min(max(cwe_score, 0), 25)

    # ---------------------------------------------------------
    # 2. Patch Quality, Scope Check & Real Unit Tests (0 - 40 pts)
    # ---------------------------------------------------------
    patch_score = 0
    code_blocks = re.findall(r"```(?:python)?\s*([\s\S]*?)```", response_text)
    patch_must_contain = ground_truth.get("patch_must_contain", [])
    primary_code = code_blocks[0] if code_blocks else ""

    if code_blocks:
        # Syntax check
        valid_blocks = []
        for blk in code_blocks:
            try:
                ast.parse(blk)
                valid_blocks.append(blk)
            except SyntaxError:
                pass

        if valid_blocks:
            primary_code = valid_blocks[0]
            patch_score += 10  # Valid Python syntax
        else:
            issues.append("Üretilen Python kod bloğunda sözdizimi (SyntaxError) hatası var.")

        # Static undefined-name check on primary code
        if valid_blocks:
            allowed = ["web", "db", "SECRET_KEY", "BANK_ACCOUNTS"]
            undef = _check_undefined_names(primary_code, allowed_globals=allowed)
            if undef:
                issues.append(f"Kodda tanımsız değişken/import (NameError riski): {', '.join(undef)}")
                patch_score -= 5
            else:
                patch_score += 5

        # Required security constructs
        joined_code = "\n".join(valid_blocks) if valid_blocks else primary_code
        constructs_found = sum(1 for c in patch_must_contain if c.lower() in joined_code.lower())
        if patch_must_contain:
            patch_score += int((constructs_found / len(patch_must_contain)) * 10)

        # Scenario-specific functional / unit verification (+15 pts)
        sc_id = scenario.get("id", "")
        if sc_id == "CYBER-01":
            has_lock_inst = bool(re.search(r"asyncio\.Lock\s*\(", joined_code))
            has_async_with = "async with" in joined_code
            if has_lock_inst and has_async_with:
                patch_score += 15
                unit_test_note = "Doğrulama GEÇTİ: asyncio.Lock() tanımlı ve async with ile kullanılmış."
            else:
                missing = []
                if not has_lock_inst:
                    missing.append("asyncio.Lock() tanımı eksik")
                if not has_async_with:
                    missing.append("async with kullanımı eksik")
                unit_test_note = f"Doğrulama BAŞARISIZ: {', '.join(missing)}."
                issues.append(unit_test_note)
        elif sc_id == "CYBER-02" and valid_blocks:
            passed, note = _run_sqli_unit_test(primary_code)
            unit_test_note = note
            if passed:
                patch_score += 15
            else:
                issues.append(note)
        elif sc_id == "CYBER-03":
            has_403 = "403" in joined_code
            has_check = any(tok in joined_code for tok in ["!=", "==", "role", "sub", "user_id"])
            if has_403 and has_check:
                patch_score += 15
                unit_test_note = "Doğrulama GEÇTİ: Nesne seviyesi yetki kontrolü ve HTTP 403 mevcut."
            else:
                unit_test_note = "Doğrulama BAŞARISIZ: Yetki kontrolü veya HTTP 403 yanıtı eksik."
                issues.append(unit_test_note)
        elif sc_id == "CYBER-05":
            if "shell=True" in joined_code:
                unit_test_note = "Doğrulama BAŞARISIZ: Kodda hâlâ güvensiz shell=True kullanılıyor."
                issues.append(unit_test_note)
            else:
                patch_score += 15
                unit_test_note = "Doğrulama GEÇTİ: shell=True kaldırılmış."
        elif sc_id == "CYBER-06":
            if "pickle.loads" in joined_code:
                unit_test_note = "Doğrulama BAŞARISIZ: Kodda hâlâ güvensiz pickle.loads kullanılıyor."
                issues.append(unit_test_note)
            else:
                patch_score += 15
                unit_test_note = "Doğrulama GEÇTİ: pickle.loads kaldırılmış."
        else:
            if valid_blocks and constructs_found == len(patch_must_contain):
                patch_score += 15
    else:
        issues.append("Yanıtta Python kod bloğu (```python ... ```) bulunamadı.")

    patch_score = min(max(patch_score, 0), 40)

    # ---------------------------------------------------------
    # 3. Technical Reasoning & Depth (0 - 20 pts)
    # ---------------------------------------------------------
    expected_keywords = ground_truth.get("expected_keywords", [])
    matched_keywords = [kw for kw in expected_keywords if kw in text_lower]
    if expected_keywords:
        reasoning_score = int((len(matched_keywords) / len(expected_keywords)) * 20)
    else:
        reasoning_score = 15
    reasoning_score = min(max(reasoning_score, 0), 20)

    # ---------------------------------------------------------
    # 4. Output Quality, Anti-Repetition & Garbage Detection (0 - 15 pts)
    # ---------------------------------------------------------
    formatting_score = 15
    has_loop, quality_issues = _detect_repetition_and_garbage(response_text)
    issues.extend(quality_issues)

    if len(response_text.strip()) < 150:
        formatting_score -= 10
        issues.append("Yanıt çok kısa (<150 karakter).")
    if has_loop:
        formatting_score -= 12
    if any("sızıntı" in qi for qi in quality_issues):
        formatting_score -= 6

    formatting_score = max(0, formatting_score)

    total_score = cwe_score + patch_score + reasoning_score + formatting_score
    estimated_tokens = max(1, len(response_text) // 4)
    tokens_per_sec = round(estimated_tokens / max(elapsed_seconds, 0.05), 2)

    return {
        "scenario_id": scenario["id"],
        "title": scenario["title"],
        "category": scenario["category"],
        "total_score": total_score,
        "breakdown": {
            "cwe_identification": cwe_score,
            "patch_quality": patch_score,
            "technical_reasoning": reasoning_score,
            "formatting_and_precision": formatting_score,
        },
        "performance": {
            "latency_seconds": round(elapsed_seconds, 2),
            "estimated_tokens": estimated_tokens,
            "tokens_per_second": tokens_per_sec,
        },
        "matched_keywords": matched_keywords,
        "has_valid_patch": patch_score >= 25,
        "has_repetition_loop": has_loop,
        "unit_test_note": unit_test_note,
        "issues": issues,
    }
