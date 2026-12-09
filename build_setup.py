"""Build a fast-launch nanobi-scan.exe and setup.exe with PyInstaller.

The app is built one-folder so it starts without extracting an archive on
every launch. Its files are copied next to dist\\nanobi-scan.exe for the
portable build, and the same folder is bundled into setup.exe for installation.

Run:  python build_setup.py
Output: dist\\nanobi-scan.exe and dist\\setup.exe
"""

from __future__ import annotations

import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent
DIST = ROOT / "dist"
VENDOR_NMAP = ROOT / "vendor" / "nmap"
VENDOR_PORTABLE = ROOT / "vendor" / "nmap-portable"
APP_NAME = "nanobi-scan"
APP_BUILD = DIST / APP_NAME
STAGE = DIST / "payload"


def portable_nmap() -> Path:
    """The ready-to-run nmap.exe extracted from the official Nmap installer."""
    candidate = VENDOR_PORTABLE / "nmap.exe"
    return candidate if candidate.is_file() else Path()


def nmap_installers() -> list[Path]:
    """Official Nmap setup files shipped for offline fallback installation."""
    if not VENDOR_NMAP.is_dir():
        return []
    return [path for path in sorted(VENDOR_NMAP.glob("nmap-*-setup.exe"))
            if path.stat().st_size > 5_000_000]


def ensure_pyinstaller() -> list[str]:
    try:
        import PyInstaller  # noqa: F401
        return [sys.executable, "-m", "PyInstaller"]
    except ImportError:
        print("PyInstaller not found - installing it...")
        subprocess.run(
            [sys.executable, "-m", "pip", "install", "--disable-pip-version-check", "pyinstaller"],
            check=True,
        )
        return [sys.executable, "-m", "PyInstaller"]


def run_build(pyinstaller: list[str], args: list[str]) -> None:
    command = [*pyinstaller, "--noconfirm", "--clean", *args]
    print("\n> " + " ".join(command))
    subprocess.run(command, cwd=ROOT, check=True)


def clear_path(path: Path) -> None:
    """Remove a stale file or folder before PyInstaller needs to replace it."""
    if not path.exists():
        return
    try:
        if path.is_dir():
            shutil.rmtree(path)
        else:
            path.unlink()
    except PermissionError as exc:
        raise SystemExit(
            f"Cannot replace {path.name} because it is in use. "
            f"Close {path.name} and run the build again."
        ) from exc


def copy_contents(source: Path, target: Path) -> None:
    """Copy a folder's contents into another folder."""
    target.mkdir(parents=True, exist_ok=True)
    for item in source.iterdir():
        destination = target / item.name
        if item.is_dir():
            if destination.exists():
                shutil.rmtree(destination)
            shutil.copytree(item, destination)
        else:
            shutil.copy2(item, destination)


def prepare_vendor() -> None:
    installers = nmap_installers()
    if installers:
        offline_dir = DIST / "vendor" / "nmap"
        offline_dir.mkdir(parents=True, exist_ok=True)
        for item in installers:
            shutil.copy2(item, offline_dir / item.name)
        print(f"Offline Nmap fallback: {installers[0].name} "
              f"({installers[0].stat().st_size / 1_048_576:.1f} MB)")
    else:
        print("Warning: no vendor/nmap/nmap-*-setup.exe found; offline fallback disabled")

    portable = portable_nmap()
    if portable:
        target = DIST / "vendor" / "nmap-portable"
        if not (target / "nmap.exe").is_file():
            # A running scan can lock nmap.exe; keep an existing good copy
            # instead of failing the whole build.
            shutil.rmtree(target, ignore_errors=True)
            shutil.copytree(VENDOR_PORTABLE, target, dirs_exist_ok=True)
        size = sum(p.stat().st_size for p in target.rglob("*") if p.is_file())
        print(f"Portable Nmap ready: {target.relative_to(ROOT)} "
              f"({size / 1_048_576:.1f} MB, no install needed)")
    else:
        print("Warning: vendor/nmap-portable/nmap.exe missing; Nmap will need installing")


def build_fast_app(pyinstaller: list[str], icon: str, splash: str) -> Path:
    """Build one-folder, then place the EXE and support files in dist root."""
    print("Building fast-launch nanobi-scan.exe ...")
    clear_path(APP_BUILD)
    clear_path(DIST / f"{APP_NAME}.exe")
    run_build(pyinstaller, [
        "--onedir", "--contents-directory", ".", "--windowed", "--icon", icon,
        "--splash", splash, "--splash-center", "primary",
        "--name", APP_NAME,
        "--add-data", f"{ROOT / 'assets'};assets",
        "nanobi.py",
    ])
    executable = APP_BUILD / f"{APP_NAME}.exe"
    if not executable.is_file():
        raise SystemExit(f"Build failed: {executable} missing")

    # Portable fast launch: EXE plus its DLLs live side by side in dist.
    copy_contents(APP_BUILD, DIST)

    # Installer payload: same fast folder, with Nmap already inside it.
    clear_path(STAGE / APP_NAME)
    copy_contents(APP_BUILD, STAGE / APP_NAME)
    vendor = DIST / "vendor"
    if vendor.is_dir():
        copy_contents(vendor, STAGE / APP_NAME / "vendor")
    shutil.rmtree(APP_BUILD, ignore_errors=True)
    return DIST / f"{APP_NAME}.exe"


def remove_work_exes() -> None:
    """Delete intermediate EXEs in build\\ so nobody runs them by mistake.

    PyInstaller writes a copy of the app EXE into build\\<name>\\ while
    assembling the bundle. That copy has no support DLLs beside it, so
    launching it fails with "Failed to load Python DLL" / "Failed to load
    Tcl DLL". The runnable EXEs live in dist\\ only.
    """
    for name in (APP_NAME, "setup"):
        work_exe = ROOT / "build" / name / f"{name}.exe"
        try:
            if work_exe.is_file():
                work_exe.unlink()
        except OSError:
            pass


def main() -> None:
    pyinstaller = ensure_pyinstaller()
    DIST.mkdir(exist_ok=True)
    prepare_vendor()

    icon = str(ROOT / "assets" / "nanobi_icon.ico")
    splash = str(ROOT / "assets" / "nanobi_splash.png")
    if not Path(splash).is_file():
        raise SystemExit(f"Splash image missing: {splash}")

    app_exe = build_fast_app(pyinstaller, icon, splash)

    print("\nBuilding setup.exe ...")
    clear_path(DIST / "setup.exe")
    setup_args = [
        "--onefile", "--windowed", "--icon", icon,
        "--splash", splash, "--splash-center", "primary",
        "--name", "setup",
        "--add-data", f"{STAGE};payload",
        "--add-data", f"{ROOT / 'assets'};assets",
        "--add-data", f"{ROOT / 'README.md'};.",
        "installer_main.py",
    ]
    run_build(pyinstaller, setup_args)

    setup_exe = DIST / "setup.exe"
    remove_work_exes()
    print("\nBuild complete:")
    for path in (app_exe, setup_exe):
        size = path.stat().st_size / 1_048_576
        print(f"  {path.relative_to(ROOT)}  ({size:.1f} MB EXE)")
    print("Fast launch: dist\\nanobi-scan.exe starts from the files beside it.")
    print("Run dist\\setup.exe to install the same fast-launch build.")


if __name__ == "__main__":
    main()
