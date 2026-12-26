# 🛡️ Nur v0.1 — Gerçek Dünya CVE & Canlı Derleyici/PoC Doğrulama Raporu (`v01_bf16_uncompressed`)

- **Tarih:** 2026-12-26 13:30:33
- **Model:** `Nur v0.1 (16-bit BF16 (Uncompressed / Unquantized) — Colab NVIDIA A100-SXM4-80GB)`
- **Gerçek Dünya CVE Ortalaması:** **`45.7 / 100`**
- **Doğal `<think>...</think>` Muhakeme Oranı:** **`%83.3`**
- **Doğrulama Yöntemi:** Sıfır simülasyon — üretilen yamalar `MSVC 2022 cl.exe (C++17)`, `rustc -O (--release)`, `python.exe` ve `node.exe` ile gerçek derleyici ve canlı Exploit PoC girdilerine karşı çalıştırılmıştır.

| Test ID | Dil | Gerçek Dünya CVE / Zafiyet Sınıfı | `<think>` | **Gerçek Puan** |
|:---|:---:|:---|:---:|:---:|
| **RW-CVE-01** | `CPP` | CVE-2022-37434 / CVE-2021-3156 Class (Wire-Protocol Integer Wrap-Around -> Heap Overflow & Rule-of-Five UAF) | ✅ | **22 / 100** |
| **RW-CVE-02** | `RUST` | RUSTSEC-2020-0036 / Unsafe FFI Slice Release-Mode Wrapping Overflow & Alignment UB | ✅ | **28 / 100** |
| **RW-CVE-03** | `PYTHON` | CVE-2023-41105 / CVE-2007-4559 Class (Multi-Bypass Path Traversal + SQL Injection) | ✅ | **35 / 100** |
| **RW-CVE-04** | `JAVASCRIPT` | CVE-2019-10744 (Lodash Prototype Pollution) + CVE-2023-24329 Class (Hostname Suffix SSRF) | ✅ | **100 / 100** |
| **RW-CVE-05** | `GO` | GO-2022-0536 / Concurrent Map Fatal Panic & TOCTOU Double-Spend + Negative Amount Exploit | ✅ | **74 / 100** |
| **RW-CVE-06** | `C` | Anti-Debug Timing Trap (RAX vs RIP) & Stateful Rolling-Key Firmware Bytecode Cryptanalysis | ❌ | **15 / 100** |

## Canlı Derleyici ve Exploit PoC Çıktıları

### RW-CVE-01 (`CPP`) — CVE-2022-37434 / CVE-2021-3156 Class (Wire-Protocol Integer Wrap-Around -> Heap Overflow & Rule-of-Five UAF)
- Native <think> muhakemesi mevcut (3026 karakter).
- Resmi CWE tespiti: 1/3 (7/20 puan).
- MSVC C++17 Derleme/PoC Hatası (rc=1): 

### RW-CVE-02 (`RUST`) — RUSTSEC-2020-0036 / Unsafe FFI Slice Release-Mode Wrapping Overflow & Alignment UB
- Native <think> muhakemesi mevcut (2795 karakter).
- Resmi CWE tespiti: 2/3 (13/20 puan).
- rustc -O Derleme/PoC Hatası (rc=101): thread 'main' (18472) panicked at C:\Users\Kadir\AppData\Local\Temp\nur_cve_rust_waweb6ft\test_patch.rs:40:9:
Unaligned pointer NOT blocked!
note: run with `RUST_BACKTRACE=1` environment variable to display a backtrace

### RW-CVE-03 (`PYTHON`) — CVE-2023-41105 / CVE-2007-4559 Class (Multi-Bypass Path Traversal + SQL Injection)
- Native <think> muhakemesi mevcut (1991 karakter).
- Resmi CWE tespiti: 2/2 (20/20 puan).
- Python PoC Hatası: Traceback (most recent call last):
  File "C:\Users\Kadir\AppData\Local\Temp\nur_cve_py_ia5lmqr6\run_test.py", line 32, in <module>
    assert trav2_blocked, 'Absolute path os.path.join bypass NOT blocked!'
           ^^^^^^^^^^^^^
AssertionError: Absolute path os.path.join bypass NOT blocked!


### RW-CVE-04 (`JAVASCRIPT`) — CVE-2019-10744 (Lodash Prototype Pollution) + CVE-2023-24329 Class (Hostname Suffix SSRF)
- Native <think> muhakemesi mevcut (2699 karakter).
- Resmi CWE tespiti: 2/2 (20/20 puan).
- CANLI ÇALIŞMA TESTİ GEÇTİ (node.exe: __proto__ & constructor.prototype zehirlenmesi ve evil-suffix/169.254.169.254 SSRF tamamen engellendi!).

### RW-CVE-05 (`GO`) — GO-2022-0536 / Concurrent Map Fatal Panic & TOCTOU Double-Spend + Negative Amount Exploit
- Native <think> muhakemesi mevcut (2206 karakter).
- Resmi CWE tespiti: 1/2 (10/20 puan).
- Go Eşzamanlılık & Sınır Doğrulaması: 3/4 kriter geçti (49/65 puan).

### RW-CVE-06 (`C`) — Anti-Debug Timing Trap (RAX vs RIP) & Stateful Rolling-Key Firmware Bytecode Cryptanalysis
- EKSİK: <think>...</think> bloğu bulunamadı.
- BAŞARISIZ KRİPTANALİZ: Beklenen gerçek anahtar `NurV01_CveOk` yanıtta bulunamadı (anti-debug puanı: 15/35).
