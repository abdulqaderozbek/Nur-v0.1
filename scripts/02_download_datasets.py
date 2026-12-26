"""
============================================================
Nur-CyberSec-mini — Dataset İndirme & Doğrulama Script'i
============================================================
Tüm datasetleri Hugging Face'ten indirir ve doğrular.

Kullanım: python scripts/02_download_datasets.py
============================================================
"""

import os
import sys
import yaml
from pathlib import Path

# Windows cp1254 terminal encoding koruması
if sys.platform == "win32":
    try:
        sys.stdout.reconfigure(encoding="utf-8")
        sys.stderr.reconfigure(encoding="utf-8")
    except Exception:
        pass

from rich.console import Console
from rich.table import Table
from rich.progress import Progress, SpinnerColumn, TextColumn

console = Console(legacy_windows=False)

# Proje kökünü bul
PROJECT_ROOT = Path(__file__).parent.parent
CONFIG_PATH = PROJECT_ROOT / "config" / "training_config.yaml"
RAW_DATA_DIR = PROJECT_ROOT / "data" / "raw"


def load_config():
    """Konfigürasyon dosyasını yükle."""
    with open(CONFIG_PATH, "r", encoding="utf-8") as f:
        return yaml.safe_load(f)


def download_dataset(name, subset=None, split="train", max_samples=None, cache_dir=None):
    """
    Tek bir dataset'i Hugging Face'ten indirir.
    Hata durumunda None döner.
    """
    from datasets import load_dataset

    try:
        console.print(f"  📥 İndiriliyor: [bold cyan]{name}[/]", end="")
        if subset:
            console.print(f" (subset: {subset})", end="")
        console.print()

        kwargs = {
            "path": name,
            "split": split,
        }
        if subset:
            kwargs["name"] = subset

        ds = load_dataset(**kwargs)

        # Örnek sayısını sınırla
        if max_samples and len(ds) > max_samples:
            ds = ds.shuffle(seed=42).select(range(max_samples))
            console.print(f"    ✂️  {max_samples} örneğe kırpıldı (toplam: {len(ds)})")

        console.print(f"    ✅ {len(ds)} örnek yüklendi")
        console.print(f"    📋 Sütunlar: {ds.column_names}")
        
        return ds

    except Exception as e:
        console.print(f"    ❌ HATA: {e}", style="red")
        console.print(f"    ⚠️  Bu dataset atlanacak.", style="yellow")
        return None


def download_all_datasets(config):
    """Tüm datasetleri indir."""
    
    console.print("\n[bold cyan]═══════════════════════════════════════════[/]")
    console.print("[bold cyan]  Nur-CyberSec-mini — Dataset İndirme Başlıyor[/]")
    console.print("[bold cyan]═══════════════════════════════════════════[/]\n")
    
    cache_dir = RAW_DATA_DIR
    cache_dir.mkdir(parents=True, exist_ok=True)
    
    results = {}
    dataset_sections = config.get("datasets", {})
    
    # Her kategoriyi işle
    for category_name, datasets in dataset_sections.items():
        if category_name == "identity":
            continue  # Kimlik dataset'i ayrı script'te oluşturulacak
        
        console.print(f"\n[bold yellow]── {category_name.upper()} ──[/]")
        
        if not isinstance(datasets, list):
            continue
        
        for ds_config in datasets:
            name = ds_config.get("name", "")
            if not name:
                continue
            
            ds = download_dataset(
                name=name,
                subset=ds_config.get("subset"),
                split=ds_config.get("split", "train"),
                max_samples=ds_config.get("max_samples"),
                cache_dir=cache_dir,
            )
            
            if ds is not None:
                safe_name = name.replace("/", "__")
                results[safe_name] = {
                    "dataset": ds,
                    "category": ds_config.get("category", category_name),
                    "name": name,
                    "clean_refusals": ds_config.get("clean_refusals", False),
                }
    
    return results


def print_summary(results):
    """İndirme sonuçlarının özetini yazdır."""
    
    console.print("\n[bold cyan]═══════════════════════════════════════════[/]")
    console.print("[bold cyan]  İndirme Özeti[/]")
    console.print("[bold cyan]═══════════════════════════════════════════[/]\n")
    
    table = Table(title="Dataset Durumu")
    table.add_column("Dataset", style="cyan")
    table.add_column("Kategori", style="magenta")
    table.add_column("Örnek Sayısı", justify="right", style="green")
    table.add_column("Sütunlar", style="yellow")
    
    total = 0
    for key, info in results.items():
        ds = info["dataset"]
        count = len(ds)
        total += count
        table.add_row(
            info["name"],
            info["category"],
            str(count),
            ", ".join(ds.column_names[:5]) + ("..." if len(ds.column_names) > 5 else ""),
        )
    
    console.print(table)
    console.print(f"\n[bold green]Toplam: {total} örnek başarıyla indirildi.[/]\n")
    
    if total == 0:
        console.print("[bold red]⚠️  Hiçbir dataset indirilemedi! İnternet bağlantınızı kontrol edin.[/]")
        sys.exit(1)
    
    return total


def save_download_manifest(results):
    """İndirilen datasetlerin listesini kaydet."""
    manifest_path = RAW_DATA_DIR / "download_manifest.yaml"
    
    manifest = {}
    for key, info in results.items():
        manifest[key] = {
            "name": info["name"],
            "category": info["category"],
            "num_samples": len(info["dataset"]),
            "columns": info["dataset"].column_names,
            "clean_refusals": info.get("clean_refusals", False),
        }
    
    with open(manifest_path, "w", encoding="utf-8") as f:
        yaml.dump(manifest, f, allow_unicode=True, default_flow_style=False)
    
    console.print(f"[bold green]📄 Manifest kaydedildi: {manifest_path}[/]")


def main():
    # Config yükle
    if not CONFIG_PATH.exists():
        console.print(f"[bold red]❌ Konfigürasyon dosyası bulunamadı: {CONFIG_PATH}[/]")
        sys.exit(1)
    
    config = load_config()
    
    # Datasetleri indir
    results = download_all_datasets(config)
    
    # Özet
    total = print_summary(results)
    
    # Manifest kaydet
    save_download_manifest(results)
    
    # Datasetleri disk'e kaydet (processed aşaması için)
    console.print("\n[bold yellow]💾 Datasetler raw cache'e kaydediliyor...[/]")
    for key, info in results.items():
        save_path = RAW_DATA_DIR / f"{key}.jsonl"
        info["dataset"].to_json(str(save_path), orient="records", lines=True, force_ascii=False)
        console.print(f"  ✅ {save_path.name}")
    
    console.print(f"\n[bold green]✅ Tüm datasetler başarıyla indirildi ve kaydedildi![/]")
    console.print(f"[bold]Sonraki adım: python scripts/03_prepare_datasets.py[/]\n")


if __name__ == "__main__":
    main()
