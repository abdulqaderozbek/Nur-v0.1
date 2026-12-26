import os
import tarfile
import hashlib

RAW_DIR = r"c:\Users\Kadir\Desktop\ai\data\realworld_raw"
OUT_DIR = r"c:\Users\Kadir\Desktop\ai\colab_pipeline"
OUT_TAR = os.path.join(OUT_DIR, "local_raw_security.tar.gz")


def main():
    os.makedirs(OUT_DIR, exist_ok=True)
    files = sorted(
        f for f in os.listdir(RAW_DIR)
        if f.endswith(".jsonl") or f.endswith(".json")
    )
    with tarfile.open(OUT_TAR, "w:gz", compresslevel=6) as tf:
        for fname in files:
            fpath = os.path.join(RAW_DIR, fname)
            tf.add(fpath, arcname=fname)
            print(f"Packed: {fname} ({os.path.getsize(fpath):,} bytes)")

    sha = hashlib.sha256(open(OUT_TAR, "rb").read()).hexdigest()
    size_mb = os.path.getsize(OUT_TAR) / (1024 * 1024)
    print(f"Archive ready: {OUT_TAR} ({size_mb:.2f} MB) | sha256={sha}")


if __name__ == "__main__":
    main()
