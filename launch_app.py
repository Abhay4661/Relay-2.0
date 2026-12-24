"""Standalone Desktop App Launcher for Relay 2.0 (Windows/macOS/Linux).

Starts app.py in the background if not already listening on 127.0.0.1:8765,
then opens Relay 2.0 in a frameless native-style app window (Edge/Chrome --app=).
Zero external dependencies required.
"""

from __future__ import annotations

import os
import platform
import shutil
import subprocess
import sys
import time
import urllib.request
import webbrowser
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent
PORT = int(os.environ.get("EXECUTOR_PORT", "8765"))
URL = f"http://127.0.0.1:{PORT}/"


def is_server_up() -> bool:
    try:
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        with opener.open(URL, timeout=1.5) as resp:
            return resp.status == 200
    except Exception:  # noqa: BLE001
        return False


def ensure_server() -> None:
    if is_server_up():
        return
    flags = 0
    if platform.system() == "Windows":
        flags = getattr(subprocess, "CREATE_NO_WINDOW", 0) | getattr(subprocess, "DETACHED_PROCESS", 0)
    subprocess.Popen(
        [sys.executable, str(BASE_DIR / "app.py")],
        cwd=str(BASE_DIR),
        creationflags=flags,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    for _ in range(30):
        if is_server_up():
            return
        time.sleep(0.25)


def open_app_window() -> None:
    candidates: list[str] = []
    if platform.system() == "Windows":
        candidates.extend([
            r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
            r"C:\Program Files\Microsoft\Edge\Application\msedge.exe",
            r"C:\Program Files\Google\Chrome\Application\chrome.exe",
            r"C:\Program Files (x86)\Google\Chrome\Application\chrome.exe",
        ])
    for name in ("msedge", "google-chrome", "chromium", "chromium-browser"):
        found = shutil.which(name)
        if found:
            candidates.append(found)

    for exe in candidates:
        if exe and Path(exe).exists():
            subprocess.Popen([exe, f"--app={URL}", "--window-size=1420,900"])
            return
    webbrowser.open(URL)


if __name__ == "__main__":
    ensure_server()
    open_app_window()
