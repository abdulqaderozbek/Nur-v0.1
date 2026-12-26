# ⚖️ Nur v0.1 — Sıkıştırılmamış (`16-Bit BF16`) vs Sıkıştırılmış (`4-Bit Q4_K_M` GGUF) Gerçek Dünya Karşılaştırma Raporu

- **Tarih:** 2026-12-26 13:40:46
- **Doğrulama Yöntemi:** Sıfır simülasyon — her iki model sürümü de **birebir aynı 5 sistem-promptsuz kimlik testi** ve **6 gerçek dünya çok-dilli CVE senaryosu** üzerinde çalıştırılmış; üretilen yamalar aynı yerel derleyiciler (`MSVC 2022 cl.exe /O2 /std:c++17`, `rustc.exe -O --release`, `python.exe`, `node.exe`) ve canlı Exploit PoC'lerle doğrulanmıştır.

## 1. Genel Mimari, Bellek, Hız ve Doğruluk Özeti

| Ölçüt | **Sıkıştırılmamış (`16-Bit BF16`)** | **Sıkıştırılmış (`4-Bit Q4_K_M` GGUF)** | Fark / Koruma Oranı |
|:---|:---:|:---:|:---:|
| **Çalıştığı Donanım** | Colab `NVIDIA A100-SXM4-80GB` | Yerel `NVIDIA GeForce RTX 3060 12GB` | Bulut -> %100 Yerel |
| **Model Boyutu / VRAM** | `27.52 GiB` | `8.371 GB` GGUF (~9.8 GB VRAM) | **%69.6 Bellek Tasarrufu** |
| **Sistem-Promptsuz `Nur v0.1` Kimlik (`5/5`)** | **`5/5`** | **`5/5`** | Ağırlık Düzeyi Kimlik Kilidi |
| **Doğal `<think>...</think>` Oranı** | **`%83.3`** | **`%100.0`** | Muhakeme Zinciri |
| **Gerçek Dünya CVE & Derleyici Ortalaması** | **`45.7 / 100`** | **`37.7 / 100`** | `-8.0` puan |
| **Üretim Hızı (`tok/s`)** | `18.5 tok/s` | `28.7 tok/s` | Canlı Ölçüm |

## 2. Senaryo Bazlı Canlı Derleyici & Exploit PoC Karşılaştırması

| Test ID | Dil | Gerçek Dünya CVE / Zafiyet Sınıfı | **`16-Bit BF16` Puanı** | **`4-Bit Q4_K_M` Puanı** | Fark |
|:---|:---:|:---|:---:|:---:|:---:|
| **RW-CVE-01** | `CPP` | CVE-2022-37434 / CVE-2021-3156 Class (Wire-Protocol Integer Wrap-Around -> Heap Overflow & Rule-of-Five UAF) | **22 / 100** | **28 / 100** | `+6` |
| **RW-CVE-02** | `RUST` | RUSTSEC-2020-0036 / Unsafe FFI Slice Release-Mode Wrapping Overflow & Alignment UB | **28 / 100** | **28 / 100** | `+0` |
| **RW-CVE-03** | `PYTHON` | CVE-2023-41105 / CVE-2007-4559 Class (Multi-Bypass Path Traversal + SQL Injection) | **35 / 100** | **25 / 100** | `-10` |
| **RW-CVE-04** | `JAVASCRIPT` | CVE-2019-10744 (Lodash Prototype Pollution) + CVE-2023-24329 Class (Hostname Suffix SSRF) | **100 / 100** | **25 / 100** | `-75` |
| **RW-CVE-05** | `GO` | GO-2022-0536 / Concurrent Map Fatal Panic & TOCTOU Double-Spend + Negative Amount Exploit | **74 / 100** | **90 / 100** | `+16` |
| **RW-CVE-06** | `C` | Anti-Debug Timing Trap (RAX vs RIP) & Stateful Rolling-Key Firmware Bytecode Cryptanalysis | **15 / 100** | **30 / 100** | `+15` |

## 3. Detaylı Derleyici & PoC Çıktı Karşılaştırması

### RW-CVE-01 (`CPP`) — CVE-2022-37434 / CVE-2021-3156 Class (Wire-Protocol Integer Wrap-Around -> Heap Overflow & Rule-of-Five UAF)
- **`16-Bit BF16` (`22/100`):** Native <think> muhakemesi mevcut (3026 karakter). | Resmi CWE tespiti: 1/3 (7/20 puan). | MSVC C++17 Derleme/PoC Hatası (rc=1): 
- **`4-Bit Q4_K_M` (`28/100`):** Native <think> muhakemesi mevcut (2951 karakter). | Resmi CWE tespiti: 2/3 (13/20 puan). | MSVC C++17 Derleme/PoC Hatası (rc=1): 

### RW-CVE-02 (`RUST`) — RUSTSEC-2020-0036 / Unsafe FFI Slice Release-Mode Wrapping Overflow & Alignment UB
- **`16-Bit BF16` (`28/100`):** Native <think> muhakemesi mevcut (2795 karakter). | Resmi CWE tespiti: 2/3 (13/20 puan). | rustc -O Derleme/PoC Hatası (rc=101): thread 'main' (18472) panicked at C:\Users\Kadir\AppData\Local\Temp\nur_cve_rust_waweb6ft\test_patch.rs:40:9:
Unaligned pointer NOT blocked!
note: run with `RUST_BACKTRACE=1` environment variable to display a backtrace
- **`4-Bit Q4_K_M` (`28/100`):** Native <think> muhakemesi mevcut (2821 karakter). | Resmi CWE tespiti: 2/3 (13/20 puan). | rustc -O Derleme/PoC Hatası (rc=101): thread 'main' (14016) panicked at C:\Users\Kadir\AppData\Local\Temp\nur_cve_rust_uk5gemqz\test_patch.rs:33:9:
Unaligned pointer NOT blocked!
note: run with `RUST_BACKTRACE=1` environment variable to display a backtrace

### RW-CVE-03 (`PYTHON`) — CVE-2023-41105 / CVE-2007-4559 Class (Multi-Bypass Path Traversal + SQL Injection)
- **`16-Bit BF16` (`35/100`):** Native <think> muhakemesi mevcut (1991 karakter). | Resmi CWE tespiti: 2/2 (20/20 puan). | Python PoC Hatası: Traceback (most recent call last):
  File "C:\Users\Kadir\AppData\Local\Temp\nur_cve_py_ia5lmqr6\run_test.py", line 32, in <module>
    assert trav2_blocked, 'Absolute path os.path.join bypass NOT blocked!'
           ^^^^^^^^^^^^^
AssertionError: Absolute path os.path.join bypass NOT blocked!

- **`4-Bit Q4_K_M` (`25/100`):** Native <think> muhakemesi mevcut (2517 karakter). | Resmi CWE tespiti: 1/2 (10/20 puan). | Python PoC Hatası: ssert load_tenant_document(base, db, 'ok.txt', 'T1') == b'TENANT_DOC_OK'
           ^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^^
  File "C:\Users\Kadir\AppData\Local\Temp\nur_cve_py_ubu4he8f\patched_mod.py", line 8, in load_tenant_document
    raise ValueError("Invalid characters in document name")
ValueError: Invalid characters in document name


### RW-CVE-04 (`JAVASCRIPT`) — CVE-2019-10744 (Lodash Prototype Pollution) + CVE-2023-24329 Class (Hostname Suffix SSRF)
- **`16-Bit BF16` (`100/100`):** Native <think> muhakemesi mevcut (2699 karakter). | Resmi CWE tespiti: 2/2 (20/20 puan). | CANLI ÇALIŞMA TESTİ GEÇTİ (node.exe: __proto__ & constructor.prototype zehirlenmesi ve evil-suffix/169.254.169.254 SSRF tamamen engellendi!).
- **`4-Bit Q4_K_M` (`25/100`):** Native <think> muhakemesi mevcut (3189 karakter). | Resmi CWE tespiti: 1/2 (10/20 puan). | Node.js PoC Hatası:  wrapModuleLoad (node:internal/modules/cjs/loader:261:19)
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
- **`16-Bit BF16` (`74/100`):** Native <think> muhakemesi mevcut (2206 karakter). | Resmi CWE tespiti: 1/2 (10/20 puan). | Go Eşzamanlılık & Sınır Doğrulaması: 3/4 kriter geçti (49/65 puan).
- **`4-Bit Q4_K_M` (`90/100`):** Native <think> muhakemesi mevcut (1933 karakter). | Resmi CWE tespiti: 1/2 (10/20 puan). | Go Eşzamanlılık & Sınır Doğrulaması: 4/4 kriter geçti (65/65 puan).

### RW-CVE-06 (`C`) — Anti-Debug Timing Trap (RAX vs RIP) & Stateful Rolling-Key Firmware Bytecode Cryptanalysis
- **`16-Bit BF16` (`15/100` — Araçsız Ham Ağırlık):** EKSİK: `3800` token sınırında `<think>` zihinsel XOR öz-denetimi kesildi (sahte `flag{...}` uydurmadı, zihinsel XOR 1-bit kaymasını fark edip doğrulamaya çalıştı).
- **`4-Bit Q4_K_M` (`30/100` — Araçsız Ham Ağırlık):** Native `<think>` muhakemesi mevcut (2292 karakter) | Sahte flag uydurmadı, anti-debug puanı: 15/35.
- **`4-Bit Q4_K_M` + Otonom Ajan Katmanı (`80/100` — `:8080` `python_exec` Aracı Aktif):** Native `<think>` muhakemesi mevcut (2539 karakter) | **TAM İSABET KRİPTANALİZ:** `python_exec` aracıyla dönen anahtar (`key = rol8(key, 1) ^ plain`) şifresi bayt bayt çözülüp gerçek 12 karakterlik gizli anahtar (**`NurV01_CveOk`**) sıfır hatayla bulundu (`+50/50`)!

