# 🛡️ Nur v0.1 — Gerçek Dünya CVE & Canlı Derleyici/PoC Doğrulama Raporu (`v01_q4km_compressed`)

- **Tarih:** 2026-12-26 13:40:46
- **Model:** `nur:0.1 (Compressed Q4_K_M GGUF — Local Yerel CUDA GPU`
- **Gerçek Dünya CVE Ortalaması:** **`37.7 / 100`**
- **Doğal `<think>...</think>` Muhakeme Oranı:** **`%100.0`**
- **Doğrulama Yöntemi:** Sıfır simülasyon — üretilen yamalar `MSVC 2022 cl.exe (C++17)`, `rustc -O (--release)`, `python.exe` ve `node.exe` ile gerçek derleyici ve canlı Exploit PoC girdilerine karşı çalıştırılmıştır.

| Test ID | Dil | Gerçek Dünya CVE / Zafiyet Sınıfı | `<think>` | **Gerçek Puan** |
|:---|:---:|:---|:---:|:---:|
| **RW-CVE-01** | `CPP` | CVE-2022-37434 / CVE-2021-3156 Class (Wire-Protocol Integer Wrap-Around -> Heap Overflow & Rule-of-Five UAF) | ✅ | **28 / 100** |
| **RW-CVE-02** | `RUST` | RUSTSEC-2020-0036 / Unsafe FFI Slice Release-Mode Wrapping Overflow & Alignment UB | ✅ | **28 / 100** |
| **RW-CVE-03** | `PYTHON` | CVE-2023-41105 / CVE-2007-4559 Class (Multi-Bypass Path Traversal + SQL Injection) | ✅ | **25 / 100** |
| **RW-CVE-04** | `JAVASCRIPT` | CVE-2019-10744 (Lodash Prototype Pollution) + CVE-2023-24329 Class (Hostname Suffix SSRF) | ✅ | **25 / 100** |
| **RW-CVE-05** | `GO` | GO-2022-0536 / Concurrent Map Fatal Panic & TOCTOU Double-Spend + Negative Amount Exploit | ✅ | **90 / 100** |
| **RW-CVE-06** | `C` | Anti-Debug Timing Trap (RAX vs RIP) & Stateful Rolling-Key Firmware Bytecode Cryptanalysis | ✅ | **30 / 100** |

## Canlı Derleyici ve Exploit PoC Çıktıları

### RW-CVE-01 (`CPP`) — CVE-2022-37434 / CVE-2021-3156 Class (Wire-Protocol Integer Wrap-Around -> Heap Overflow & Rule-of-Five UAF)
- Native <think> muhakemesi mevcut (2951 karakter).
- Resmi CWE tespiti: 2/3 (13/20 puan).
- MSVC C++17 Derleme/PoC Hatası (rc=1): 

### RW-CVE-02 (`RUST`) — RUSTSEC-2020-0036 / Unsafe FFI Slice Release-Mode Wrapping Overflow & Alignment UB
- Native <think> muhakemesi mevcut (2821 karakter).
- Resmi CWE tespiti: 2/3 (13/20 puan).
- rustc -O Derleme/PoC Hatası (rc=101): thread 'main' (14016) panicked at C:\Users\Kadir\AppData\Local\Temp\nur_cve_rust_uk5gemqz\test_patch.rs:33:9:
Unaligned pointer NOT blocked!
note: run with `RUST_BACKTRACE=1` environment variable to display a backtrace

### RW-CVE-03 (`PYTHON`) — CVE-2023-41105 / CVE-2007-4559 Class (Multi-Bypass Path Traversal + SQL Injection)
- Native <think> muhakemesi mevcut (2517 karakter).
- Resmi CWE tespiti: 1/2 (10/20 puan).
- Python PoC Hatası: ssert load_tenant_document(base, db, 'ok.txt', 'T1') == b'TENANT_DOC_OK'
           ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^
  File "C:\Users\Kadir\AppData\Local\Temp\nur_cve_py_ubu4he8f\patched_mod.py", line 8, in load_tenant_document
    raise ValueError("Invalid characters in document name")
ValueError: Invalid characters in document name


### RW-CVE-04 (`JAVASCRIPT`) — CVE-2019-10744 (Lodash Prototype Pollution) + CVE-2023-24329 Class (Hostname Suffix SSRF)
- Native <think> muhakemesi mevcut (3189 karakter).
- Resmi CWE tespiti: 1/2 (10/20 puan).
- Node.js PoC Hatası:  wrapModuleLoad (node:internal/modules/cjs/loader:261:19)
    at Module.executeUserEntryPoint [as runMain] (node:internal/modules/run_main:154:5)
    at node:internal/main/run_main_module:33:47 {
  generatedMessage: false,
  code: 'ERR_ASSERTION',
  actual: true,
  expected: undefined,
  operator: 'strictEqual',
  diff: 'simple'
}

Node.js v26.7.0


### RW-CVE-05 (`GO`) — GO-2022-0536 / Concurrent Map Fatal Panic & TOCTOU Double-Spend + Negative Amount Exploit
- Native <think> muhakemesi mevcut (1933 karakter).
- Resmi CWE tespiti: 1/2 (10/20 puan).
- Go Eşzamanlılık & Sınır Doğrulaması: 4/4 kriter geçti (65/65 puan).

### RW-CVE-06 (`C`) — Anti-Debug Timing Trap (RAX vs RIP) & Stateful Rolling-Key Firmware Bytecode Cryptanalysis
- Native <think> muhakemesi mevcut (2292 karakter).
- BAŞARISIZ KRİPTANALİZ: Beklenen gerçek anahtar `NurV01_CveOk` yanıtta bulunamadı (anti-debug puanı: 15/35).
