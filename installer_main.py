"""nanobi-scan setup wizard (compiled to setup.exe by build_setup.py).

Installs per-user by default, with a Browse button so the user can choose the
destination folder. Creates Start menu + desktop shortcuts and an uninstaller.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

import tkinter as tk
from tkinter import filedialog, messagebox, ttk

try:  # provided by PyInstaller only when setup.exe is built with --splash
    import pyi_splash  # type: ignore
except ImportError:  # running from source
    pyi_splash = None

SOURCE = Path(__file__).resolve().parent
BUNDLE = Path(getattr(sys, "_MEIPASS", SOURCE))
BG = "#000000"
BG_2 = "#050505"
BG_3 = "#0A0A0A"
LINE = "#333333"
FG = "#FFFFFF"
MUTED = "#FFFFFF"
CYAN = "#FFFFFF"
MINT = "#FFFFFF"

APP_NAME = "nanobi-scan"
REG_KEY = r"HKCU\Software\Microsoft\Windows\CurrentVersion\Uninstall\nanobi-scan"


def payload_dir() -> Path:
    """Fast one-folder build bundled by setup.exe."""
    candidate = BUNDLE / "payload" / APP_NAME
    return candidate if candidate.is_dir() else SOURCE / "dist"


def payload_path(name: str) -> Path:
    candidate = payload_dir() / name
    if candidate.is_file():
        return candidate
    return SOURCE / "dist" / name


def bundled_asset(name: str) -> Path:
    candidate = BUNDLE / "assets" / name
    return candidate if candidate.is_file() else SOURCE / "assets" / name


def bundled_nmap_dir() -> Path:
    candidate = BUNDLE / "vendor" / "nmap"
    return candidate if candidate.is_dir() else SOURCE / "vendor" / "nmap"


def bundled_portable_dir() -> Path:
    candidate = BUNDLE / "vendor" / "nmap-portable"
    return candidate if candidate.is_dir() else SOURCE / "vendor" / "nmap-portable"


def default_destination() -> str:
    local = os.environ.get("LOCALAPPDATA", str(Path.home() / "AppData" / "Local"))
    return str(Path(local) / APP_NAME)


def ps(value: str) -> str:
    return "'" + value.replace("'", "''") + "'"


def run_ps(script: str) -> None:
    subprocess.run(
        ["powershell", "-NoProfile", "-NonInteractive", "-Command", script],
        capture_output=True, text=True, timeout=25,
        creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
    )


def make_shortcut(link: Path, target: Path, icon: Path, description: str) -> None:
    link.parent.mkdir(parents=True, exist_ok=True)
    run_ps(
        "$ws = New-Object -ComObject WScript.Shell\n"
        f"$sc = $ws.CreateShortcut({ps(str(link))})\n"
        f"$sc.TargetPath = {ps(str(target))}\n"
        f"$sc.WorkingDirectory = {ps(str(target.parent))}\n"
        f"$sc.IconLocation = {ps(str(icon))}\n"
        f"$sc.Description = {ps(description)}\n"
        "$sc.Save()\n"
    )


def reg_add(name: str, value: str) -> None:
    subprocess.run(
        ["reg", "add", REG_KEY, "/v", name, "/t", "REG_SZ", "/d", value, "/f"],
        capture_output=True, text=True, timeout=15,
        creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
    )


class Setup(tk.Tk):
    def __init__(self) -> None:
        super().__init__()
        self.title(f"{APP_NAME} Setup")
        self.geometry("620x480")
        self.resizable(False, False)
        self.configure(bg=BG)

        self.logo = tk.PhotoImage(file=str(bundled_asset("nanobi_logo.png"))).subsample(4)
        tk.Label(self, image=self.logo, bg=BG).pack(pady=(24, 0))
        ttk.Label(self, text="MULTI-TOOL SECURITY WORKSPACE",
                  style="Muted.TLabel").pack(pady=(2, 18))

        frame = ttk.Frame(self, padding=(20, 0))
        frame.pack(fill="x")
        ttk.Label(frame, text="Destination folder").pack(anchor="w")
        row = ttk.Frame(frame)
        row.pack(fill="x", pady=(6, 4))
        self.dest = tk.StringVar(value=default_destination())
        ttk.Entry(row, textvariable=self.dest, width=52).pack(side="left", fill="x", expand=True)
        ttk.Button(row, text="Browse...", command=self.browse).pack(side="left", padx=(8, 0))

        options = ttk.Frame(frame)
        options.pack(fill="x", pady=12)
        self.desktop_var = tk.BooleanVar(value=True)
        self.start_var = tk.BooleanVar(value=True)
        ttk.Checkbutton(options, text="Create desktop shortcut",
                        variable=self.desktop_var).pack(anchor="w")
        ttk.Checkbutton(options, text="Create Start menu shortcut",
                        variable=self.start_var).pack(anchor="w")

        self.status = tk.StringVar(value="Ready to install.")
        ttk.Label(self, textvariable=self.status, style="Muted.TLabel").pack(anchor="w", padx=22)
        self.detail = tk.Text(self, bg=BG_2, fg=MUTED, relief="flat",
                              wrap="word", height=6, font=("Consolas", 9), padx=10, pady=8)
        self.detail.pack(fill="both", expand=True, padx=20, pady=10)
        self.detail.configure(state="disabled")

        buttons = ttk.Frame(self)
        buttons.pack(pady=(0, 20))
        self.install_btn = ttk.Button(buttons, text="Install", style="Accent.TButton",
                                      command=self.install)
        self.install_btn.pack(side="left", padx=6)
        self.launch_btn = ttk.Button(buttons, text="Launch nanobi-scan",
                                     command=self.launch, state="disabled")
        self.launch_btn.pack(side="left", padx=6)
        ttk.Button(buttons, text="Close", command=self.destroy).pack(side="left", padx=6)

        self._style()

    def _style(self) -> None:
        s = ttk.Style(self)
        s.theme_use("clam")
        s.configure(".", background=BG, foreground=FG, font=("Segoe UI", 10))
        s.configure("TFrame", background=BG)
        s.configure("TLabel", background=BG, foreground=FG)
        s.configure("Muted.TLabel", background=BG, foreground=MUTED)
        s.configure("TEntry", fieldbackground=BG_3, foreground=FG,
                    insertcolor=FG, bordercolor=LINE, padding=6)
        s.configure("TButton", background=BG_3, foreground=FG, bordercolor=LINE, padding=(12, 7))
        s.map("TButton", background=[("active", LINE)])
        s.configure("Accent.TButton", background="#2A2A2A", foreground="#FFFFFF",
                    bordercolor="#FFFFFF", font=("Segoe UI", 10, "bold"), padding=(16, 7))
        s.map("Accent.TButton", background=[("active", "#444444")], foreground=[("active", "#FFFFFF")])
        s.configure("TCheckbutton", background=BG, foreground=FG)

    def _write(self, message: str) -> None:
        self.detail.configure(state="normal")
        self.detail.insert("end", message + "\n")
        self.detail.see("end")
        self.detail.configure(state="disabled")
        self.status.set(message)
        self.update_idletasks()

    def browse(self) -> None:
        chosen = filedialog.askdirectory(title="Choose install folder",
                                         initialdir=self.dest.get() or str(Path.home()))
        if chosen:
            self.dest.set(chosen)

    def launch(self) -> None:
        exe = Path(self.dest.get()) / f"{APP_NAME}.exe"
        if exe.is_file():
            subprocess.Popen([str(exe)], cwd=str(exe.parent))

    def install(self) -> None:
        destination = Path(self.dest.get().strip().strip('"'))
        if not destination:
            messagebox.showwarning(APP_NAME, "Choose a destination folder.")
            return
        fast_dir = BUNDLE / "payload" / APP_NAME
        source_exe = payload_path(f"{APP_NAME}.exe")
        if not fast_dir.is_dir() and not source_exe.is_file():
            messagebox.showerror(APP_NAME, f"Missing payload: {source_exe}")
            return
        try:
            destination.mkdir(parents=True, exist_ok=True)
            self._write(f"Installing to {destination}")
            target_exe = destination / f"{APP_NAME}.exe"

            # Remove stale runtime files from previous installs to avoid conflicts.
            for name in ("assets", "vendor", "_tcl_data", "_tk_data", "tcl8", "payload"):
                old = destination / name
                if old.is_dir():
                    shutil.rmtree(old, ignore_errors=True)
            for pat in ("*.dll", "*.pyd", "*.zip", "*.manifest"):
                for old in destination.glob(pat):
                    try:
                        old.unlink()
                    except OSError:
                        pass

            if fast_dir.is_dir():
                self._write("Copying fast-launch app files...")
                shutil.copytree(fast_dir, destination, dirs_exist_ok=True)
                self._write("nanobi starts without unpacking an archive on every run.")
            else:
                shutil.copy2(source_exe, target_exe)
                assets = destination / "assets"
                assets.mkdir(exist_ok=True)
                bundled = BUNDLE / "assets"
                if bundled.is_dir():
                    for item in bundled.iterdir():
                        if item.is_file():
                            shutil.copy2(item, assets / item.name)
                        elif item.is_dir():
                            shutil.copytree(item, assets / item.name, dirs_exist_ok=True)

                offline = bundled_nmap_dir()
                installers = ([path for path in sorted(offline.glob("nmap-*-setup.exe"))
                               if path.stat().st_size > 5_000_000]
                              if offline.is_dir() else [])
                if installers:
                    self._write("Copying offline Nmap installer...")
                    target_dir = destination / "vendor" / "nmap"
                    target_dir.mkdir(parents=True, exist_ok=True)
                    for item in installers:
                        shutil.copy2(item, target_dir / item.name)

                portable = bundled_portable_dir()
                if (portable / "nmap.exe").is_file():
                    self._write("Copying ready-to-run portable Nmap...")
                    target_dir = destination / "vendor" / "nmap-portable"
                    if target_dir.exists():
                        shutil.rmtree(target_dir)
                    shutil.copytree(portable, target_dir)

            icon = destination / "assets" / "nanobi_icon.ico"
            if not icon.is_file():
                icon = target_exe

            readme = BUNDLE / "README.md"
            if readme.is_file():
                shutil.copy2(readme, destination / "README.md")

            self._write("Creating shortcuts...")
            if self.desktop_var.get():
                desktop = Path(os.environ.get("USERPROFILE", str(Path.home()))) / "Desktop"
                make_shortcut(desktop / f"{APP_NAME}.lnk", target_exe, icon,
                              "nanobi multi-tool security workspace")
            if self.start_var.get():
                start = Path(os.environ.get("APPDATA", "")) / "Microsoft" / "Windows" / "Start Menu" / "Programs" / APP_NAME
                if start.parent.is_dir():
                    make_shortcut(start / f"{APP_NAME}.lnk", target_exe, icon,
                                  "nanobi multi-tool security workspace")

            self._write("Registering uninstaller...")
            bat = destination / "uninstall.bat"
            bat.write_text(self._uninstall_script(destination), encoding="utf-8")
            reg_add("DisplayName", APP_NAME)
            reg_add("Publisher", "nanobi")
            reg_add("InstallLocation", str(destination))
            reg_add("DisplayIcon", str(icon))
            reg_add("UninstallString", f'cmd /c "{bat}"')
            (destination / "install_info.json").write_text(
                json.dumps({"version": "1.0.0", "path": str(destination)}, indent=2),
                encoding="utf-8")

            self._write("Installation complete.")
            self.install_btn.configure(state="disabled")
            self.launch_btn.configure(state="normal")
            messagebox.showinfo(APP_NAME, f"{APP_NAME} installed to:\n{destination}")
        except Exception as exc:  # noqa: BLE001
            messagebox.showerror(APP_NAME, f"Installation failed:\n{exc}")
            self._write(f"Failed: {exc}")

    @staticmethod
    def _uninstall_script(destination: Path) -> str:
        desktop = Path(os.environ.get("USERPROFILE", str(Path.home()))) / "Desktop" / f"{APP_NAME}.lnk"
        start = Path(os.environ.get("APPDATA", "")) / "Microsoft" / "Windows" / "Start Menu" / "Programs" / APP_NAME / f"{APP_NAME}.lnk"
        # Remove known runtime dirs/files from the fast-launch onedir install.
        # Keep this list aligned with PyInstaller --contents-directory . output.
        cleanup_dirs = ["assets", "vendor", "_tcl_data", "_tk_data", "tcl8", "payload"]
        cleanup_patterns = ["*.dll", "*.pyd", "*.zip", "*.ico", "*.png", "*.manifest", "*.pkg"]
        dir_cmds = "\n".join(
            f'rmdir /S /Q "%~dp0{d}" >nul 2>&1' for d in cleanup_dirs
        )
        file_cmds = "\n".join(
            f'for %%f in ("%~dp0{p}") do del /Q "%%f" >nul 2>&1' for p in cleanup_patterns
        )
        return f"""@echo off
title {APP_NAME} Uninstall
echo Removing {APP_NAME}...
taskkill /IM {APP_NAME}.exe /F >nul 2>&1
powershell -NoProfile -Command "Remove-Item -LiteralPath {ps(str(desktop))} -Force -ErrorAction SilentlyContinue"
powershell -NoProfile -Command "Remove-Item -LiteralPath {ps(str(start))} -Force -ErrorAction SilentlyContinue"
reg delete "{REG_KEY}" /f >nul 2>&1
{dir_cmds}
{file_cmds}
del "%~dp0{APP_NAME}.exe" >nul 2>&1
del "%~dp0README.md" >nul 2>&1
del "%~dp0install_info.json" >nul 2>&1
echo Done. You may now delete this folder.
echo If uninstall.bat remains, delete it manually.
pause
"""


def main() -> None:
    app = Setup()

    def close_splash() -> None:
        if pyi_splash is None:
            return
        try:
            pyi_splash.update_text("Ready")
            pyi_splash.close()
        except Exception:  # noqa: BLE001 - splash API is optional/experimental
            pass

    app.after(150, close_splash)
    app.mainloop()


if __name__ == "__main__":
    main()
