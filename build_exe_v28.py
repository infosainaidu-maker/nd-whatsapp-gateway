#!/usr/bin/env python3
"""PyInstaller build script for ND WhatsApp Gateway V28 (Complete Repair Release)."""

from __future__ import annotations

import shutil
import subprocess
import sys
from pathlib import Path

SOURCE_DIR = Path(__file__).resolve().parent
PROJECT_ROOT = SOURCE_DIR.parent
EXE_DIR = PROJECT_ROOT / "exe"
BUILD_DIR = SOURCE_DIR / "_pyinstaller_build_v28"


def main() -> None:
    EXE_DIR.mkdir(parents=True, exist_ok=True)
    BUILD_DIR.mkdir(parents=True, exist_ok=True)

    static_src = SOURCE_DIR / "static"
    version_src = SOURCE_DIR / "VERSION"
    if not static_src.is_dir():
        print(f"[ERROR] Missing static frontend directory: {static_src}")
        sys.exit(1)
    if not version_src.is_file():
        print(f"[ERROR] Missing VERSION file: {version_src}")
        sys.exit(1)

    version = version_src.read_text(encoding="utf-8").strip()
    print(f"Building ND WhatsApp Gateway V28 (version {version})...")

    cmd = [
        sys.executable,
        "-m",
        "PyInstaller",
        "--noconfirm",
        "--clean",
        "--onefile",
        "--name",
        "NDWhatsAppGateway_v28",
        "--distpath",
        str(EXE_DIR),
        "--workpath",
        str(BUILD_DIR / "work"),
        "--specpath",
        str(BUILD_DIR),
        "--add-data",
        f"{static_src};static",
        "--add-data",
        f"{version_src};.",
        "--hidden-import",
        "playwright",
        "--hidden-import",
        "playwright.sync_api",
        "--hidden-import",
        "dotenv",
        "--hidden-import",
        "openpyxl",
        "--hidden-import",
        "PIL",
        "--hidden-import",
        "PIL.Image",
        "--hidden-import",
        "PIL.ImageDraw",
        "--hidden-import",
        "PIL.ImageFont",
        "--hidden-import",
        "device_auth",
        "--hidden-import",
        "doc_utils",
        "--hidden-import",
        "file_validation",
        "--hidden-import",
        "security",
        str(SOURCE_DIR / "app.py"),
    ]
    print("Running:", " ".join(cmd))
    res = subprocess.run(cmd, cwd=str(SOURCE_DIR))
    if res.returncode != 0:
        sys.exit(res.returncode)

    exe_path = EXE_DIR / "NDWhatsAppGateway_v28.exe"
    print(f"\n[SUCCESS] Built executable: {exe_path}")
    if exe_path.exists():
        print(f"Size: {exe_path.stat().st_size / (1024 * 1024):.2f} MB")

    # Clean up temporary build artifacts inside repo
    if BUILD_DIR.exists():
        shutil.rmtree(BUILD_DIR, ignore_errors=True)


if __name__ == "__main__":
    main()
