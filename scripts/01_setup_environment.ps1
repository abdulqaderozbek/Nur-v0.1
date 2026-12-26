# ============================================================
# Nur-CyberSec — Ortam Kurulum Script'i (Windows PowerShell)
# ============================================================
# Kullanım: .\scripts\01_setup_environment.ps1
# ============================================================

$ErrorActionPreference = "Stop"
$ProjectRoot = Split-Path -Parent (Split-Path -Parent $MyInvocation.MyCommand.Path)
Set-Location $ProjectRoot

Write-Host "============================================" -ForegroundColor Cyan
Write-Host "  Nur-CyberSec — Ortam Kurulumu Başlıyor" -ForegroundColor Cyan
Write-Host "============================================" -ForegroundColor Cyan
Write-Host ""

# --- 1. Python Sürüm Kontrolü ---
Write-Host "[1/6] Python sürümü kontrol ediliyor..." -ForegroundColor Yellow
try {
    $pythonVersion = python --version 2>&1
    Write-Host "  ✅ $pythonVersion bulundu" -ForegroundColor Green
    
    # Sürüm kontrolü (3.10-3.12 gerekli)
    if ($pythonVersion -match "Python (\d+)\.(\d+)") {
        $major = [int]$Matches[1]
        $minor = [int]$Matches[2]
        if ($major -ne 3 -or $minor -lt 10 -or $minor -gt 12) {
            Write-Host "  ⚠️ Python 3.10-3.12 önerilir. Mevcut: $pythonVersion" -ForegroundColor Red
            Write-Host "  Python 3.10-3.12 indirin: https://www.python.org/downloads/" -ForegroundColor Red
            exit 1
        }
    }
} catch {
    Write-Host "  ❌ Python bulunamadı! Python 3.10-3.12 kurun." -ForegroundColor Red
    Write-Host "  İndirme: https://www.python.org/downloads/" -ForegroundColor Red
    exit 1
}

# --- 2. NVIDIA GPU Kontrolü ---
Write-Host "[2/6] NVIDIA GPU kontrol ediliyor..." -ForegroundColor Yellow
try {
    $nvidiaSmi = nvidia-smi --query-gpu=name,memory.total --format=csv,noheader 2>&1
    Write-Host "  ✅ GPU: $nvidiaSmi" -ForegroundColor Green
} catch {
    Write-Host "  ❌ NVIDIA GPU veya driver bulunamadı!" -ForegroundColor Red
    Write-Host "  NVIDIA Driver indirin: https://www.nvidia.com/drivers/" -ForegroundColor Red
    exit 1
}

# --- 3. Virtual Environment Oluştur ---
Write-Host "[3/6] Python virtual environment oluşturuluyor..." -ForegroundColor Yellow
$venvPath = Join-Path $ProjectRoot "venv"

if (Test-Path $venvPath) {
    Write-Host "  ℹ️ Mevcut venv bulundu, kullanılıyor..." -ForegroundColor Cyan
} else {
    python -m venv $venvPath
    Write-Host "  ✅ venv oluşturuldu: $venvPath" -ForegroundColor Green
}

# --- 4. venv Aktifleştir ---
Write-Host "[4/6] Virtual environment aktifleştiriliyor..." -ForegroundColor Yellow
$activateScript = Join-Path $venvPath "Scripts\Activate.ps1"

if (-not (Test-Path $activateScript)) {
    Write-Host "  ❌ Activate script bulunamadı!" -ForegroundColor Red
    exit 1
}

& $activateScript
Write-Host "  ✅ venv aktif" -ForegroundColor Green

# --- 5. Pip Güncelle & Bağımlılıkları Kur ---
Write-Host "[5/6] Bağımlılıklar kuruluyor (bu birkaç dakika sürebilir)..." -ForegroundColor Yellow

# Pip güncelle
python -m pip install --upgrade pip --quiet

# PyTorch + CUDA kurulumu (önce)
Write-Host "  📦 PyTorch + CUDA kuruluyor..." -ForegroundColor Cyan
pip install torch torchvision torchaudio --index-url https://download.pytorch.org/whl/cu124 --quiet

# Unsloth kurulumu
Write-Host "  📦 Unsloth kuruluyor..." -ForegroundColor Cyan
pip install unsloth --quiet

# Geri kalan bağımlılıklar
Write-Host "  📦 Diğer bağımlılıklar kuruluyor..." -ForegroundColor Cyan
pip install transformers peft trl accelerate bitsandbytes datasets huggingface_hub --quiet
pip install pyyaml rich tqdm pandas sentencepiece protobuf --quiet

Write-Host "  ✅ Tüm bağımlılıklar kuruldu" -ForegroundColor Green

# --- 6. Kurulum Doğrulama ---
Write-Host "[6/6] Kurulum doğrulanıyor..." -ForegroundColor Yellow

$verifyScript = @"
import torch
import sys

print(f'  Python:       {sys.version.split()[0]}')
print(f'  PyTorch:      {torch.__version__}')
print(f'  CUDA Mevcut:  {torch.cuda.is_available()}')

if torch.cuda.is_available():
    print(f'  GPU:          {torch.cuda.get_device_name(0)}')
    print(f'  VRAM:         {torch.cuda.get_device_properties(0).total_mem / 1024**3:.1f} GB')
    print(f'  CUDA Sürümü:  {torch.version.cuda}')
else:
    print('  ⚠️ CUDA kullanılamıyor! GPU eğitimi çalışmayacak.')
    sys.exit(1)

try:
    from unsloth import FastLanguageModel
    print(f'  Unsloth:      ✅ Yüklendi')
except ImportError:
    print(f'  Unsloth:      ❌ Yüklenemedi')
    sys.exit(1)

try:
    import peft, trl, bitsandbytes, datasets
    print(f'  PEFT:         ✅')
    print(f'  TRL:          ✅')
    print(f'  BitsAndBytes: ✅')
    print(f'  Datasets:     ✅')
except ImportError as e:
    print(f'  ❌ Eksik kütüphane: {e}')
    sys.exit(1)

print()
print('  ✅ Tüm doğrulamalar başarılı!')
"@

python -c $verifyScript

Write-Host ""
Write-Host "============================================" -ForegroundColor Cyan
Write-Host "  ✅ Ortam Kurulumu Tamamlandı!" -ForegroundColor Green
Write-Host "============================================" -ForegroundColor Cyan
Write-Host ""
Write-Host "Sonraki adımlar:" -ForegroundColor Yellow
Write-Host "  1. venv'i aktifleştirin: .\venv\Scripts\Activate.ps1" -ForegroundColor White
Write-Host "  2. Dataset'leri indirin: python scripts\02_download_datasets.py" -ForegroundColor White
Write-Host ""
