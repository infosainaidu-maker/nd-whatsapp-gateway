#!/usr/bin/env python3
"""PyInstaller build script for ND WhatsApp Gateway V27 (Learning AI Release)."""

from __future__ import annotations

import shutil
import subprocess
import sys
from pathlib import Path

SOURCE_DIR = Path(__file__).resolve().parent
PROJECT_ROOT = SOURCE_DIR.parent
EXE_DIR = PROJECT_ROOT / "exe"
BUILD_DIR = SOURCE_DIR / "_pyinstaller_build_v27"


def main() -> None:
    EXE_DIR.mkdir(parents=True, exist_ok=True)
    BUILD_DIR.mkdir(parents=True, exist_ok=True)

    static_src = SOURCE_DIR / "static"
    add_data = f"{static_src};static"

    cmd = [
        sys.executable,
        "-m",
        "PyInstaller",
        "--noconfirm",
        "--clean",
        "--onefile",
        "--name",
        "NDWhatsAppGateway_v27",
        "--distpath",
        str(EXE_DIR),
        "--workpath",
        str(BUILD_DIR / "work"),
        "--specpath",
        str(BUILD_DIR),
        "--add-data",
        add_data,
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
        str(SOURCE_DIR / "app.py"),
    ]
    print("Running:", " ".join(cmd))
    res = subprocess.run(cmd, cwd=str(SOURCE_DIR))
    if res.returncode != 0:
        sys.exit(res.returncode)

    exe_path = EXE_DIR / "NDWhatsAppGateway_v27.exe"
    print(f"\n[SUCCESS] Built executable: {exe_path}")
    if exe_path.exists():
        print(f"Size: {exe_path.stat().st_size / (1024 * 1024):.2f} MB")

    # Clean up temporary build artifacts inside source
    if BUILD_DIR.exists():
        shutil.rmtree(BUILD_DIR, ignore_errors=True)


if __name__ == "__main__":
    main()