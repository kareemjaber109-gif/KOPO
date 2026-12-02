#!/usr/bin/env python3
"""Start KOPO with one command (or a double-click on KOPO.bat / KOPO.command).

What it does:
  1. First run only: creates .venv and installs the Python packages the app needs.
  2. Builds the website if needed (only when Node.js is installed; a ready build
     ships in frontend/dist, so Node.js is optional).
  3. First run only: asks you to choose the admin email and password, and creates
     a private signing secret in .kopo/local.env. The password is never saved.
  4. Starts the server and opens http://127.0.0.1:<port> in your browser.

Options:
  --full            install the full ML stack (requirements.txt: PyTorch, XGBoost...)
  --port N          preferred port (default 8000; the next free one is used if busy)
  --no-browser      do not open the browser
  --no-build        never rebuild the website
  --admin-email E   / --admin-password P   (or env KOPO_ADMIN_EMAIL / KOPO_ADMIN_PASSWORD)
                    set the first admin without prompts
Uses only the Python standard library, so it runs before anything is installed.
"""
from __future__ import annotations

import argparse
import getpass
import hashlib
import os
import re
import secrets
import shutil
import socket
import sqlite3
import subprocess
import sys
import time
import urllib.request
import webbrowser
from pathlib import Path

ROOT = Path(__file__).resolve().parent
VENV = ROOT / ".venv"
CONFIG_DIR = ROOT / ".kopo"
CONFIG = CONFIG_DIR / "local.env"
FRONTEND = ROOT / "frontend"
SITE = FRONTEND / "dist"
DATA = ROOT / "data"
EMAIL_RE = re.compile(r"^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$")


def say(msg: str = "") -> None:
    print(f"[KOPO] {msg}" if msg else "", flush=True)


def fail(msg: str) -> None:
    say("")
    say(f"ERROR: {msg}")
    sys.exit(1)


# ── 1. Python environment ────────────────────────────────────────────────────
def venv_python() -> Path:
    return VENV / ("Scripts/python.exe" if os.name == "nt" else "bin/python")


def ensure_venv(full: bool) -> Path:
    if sys.version_info < (3, 10):
        fail(f"Python 3.10 or newer is needed (you have {sys.version.split()[0]}). "
             "Get it from https://www.python.org/downloads/")
    py = venv_python()
    if not py.exists():
        say("First run: creating the Python environment (.venv)...")
        subprocess.run([sys.executable, "-m", "venv", str(VENV)], check=True)
    req = ROOT / ("requirements.txt" if full else "requirements-api.txt")
    stamp = VENV / f".kopo-installed-{req.stem}"
    digest = hashlib.sha256(req.read_bytes()).hexdigest()
    if stamp.exists() and stamp.read_text().strip() == digest:
        return py
    say(f"Installing Python packages from {req.name} (first run takes a few minutes)...")
    subprocess.run([str(py), "-m", "pip", "install", "--disable-pip-version-check", "-q", "--upgrade", "pip"], check=False)
    r = subprocess.run([str(py), "-m", "pip", "install", "--disable-pip-version-check", "-r", str(req)])
    if r.returncode != 0:
        fail("Installing packages failed. Check your internet connection and run again.")
    stamp.write_text(digest)
    return py


# ── 2. Website build ─────────────────────────────────────────────────────────
def newest_mtime(*paths: Path) -> float:
    latest = 0.0
    for base in paths:
        if base.is_file():
            latest = max(latest, base.stat().st_mtime)
        elif base.is_dir():
            for p in base.rglob("*"):
                if p.is_file():
                    latest = max(latest, p.stat().st_mtime)
    return latest


def ensure_site(no_build: bool) -> None:
    index = SITE / "index.html"
    npm = shutil.which("npm")
    sources = [FRONTEND / "src", FRONTEND / "index.html", FRONTEND / "vite.config.js", FRONTEND / "package.json"]
    stale = index.exists() and newest_mtime(*sources) > index.stat().st_mtime + 1
    if index.exists() and (not stale or no_build or not npm):
        return
    if not npm:
        fail("The website is not built and Node.js is not installed. "
             "Install Node.js from https://nodejs.org or download the project again.")
    say("Building the website (needs Node.js; one time after each update)...")
    if not (FRONTEND / "node_modules").exists():
        if subprocess.run([npm, "install", "--no-audit", "--no-fund"], cwd=FRONTEND, shell=os.name == "nt").returncode != 0:
            fail("npm install failed.")
    if subprocess.run([npm, "run", "build"], cwd=FRONTEND, shell=os.name == "nt").returncode != 0:
        if index.exists():
            say("Build failed; using the existing build in frontend/dist.")
            return
        fail("Building the website failed.")


# ── 3. Local settings and first admin ────────────────────────────────────────
def read_config() -> dict[str, str]:
    cfg: dict[str, str] = {}
    if CONFIG.exists():
        for line in CONFIG.read_text(encoding="utf-8").splitlines():
            if "=" in line and not line.lstrip().startswith("#"):
                k, v = line.split("=", 1)
                cfg[k.strip()] = v.strip()
    return cfg


def write_config(cfg: dict[str, str]) -> None:
    CONFIG_DIR.mkdir(exist_ok=True)
    lines = ["# KOPO local settings (created by run_kopo.py). Private: never commit this file."]
    lines += [f"{k}={v}" for k, v in cfg.items()]
    CONFIG.write_text("\n".join(lines) + "\n", encoding="utf-8")
    (CONFIG_DIR / ".gitignore").write_text("*\n", encoding="utf-8")


def db_path(cfg: dict[str, str]) -> Path:
    url = cfg.get("DATABASE_URL", "sqlite+aiosqlite:///./data/alerts.db")
    return (ROOT / url.split(":///", 1)[1]).resolve() if url.startswith("sqlite") else Path()


def admin_exists(db: Path) -> bool:
    if not db.is_file():
        return False
    try:
        with sqlite3.connect(db) as c:
            return c.execute("SELECT 1 FROM users WHERE role IN ('admin','lead') LIMIT 1").fetchone() is not None
    except sqlite3.Error:
        return False


def ask_admin(email_arg: str | None, password_arg: str | None) -> tuple[str, str]:
    email = (email_arg or os.environ.get("KOPO_ADMIN_EMAIL") or "").strip().lower()
    password = password_arg or os.environ.get("KOPO_ADMIN_PASSWORD") or ""
    interactive = sys.stdin.isatty() and not (email and password)
    if interactive:
        say("")
        say("Create the admin account (you will use it to sign in).")
    while not EMAIL_RE.match(email):
        if not interactive:
            fail("Admin email is missing or invalid (use --admin-email).")
        email = (input("  Admin email [admin@kopo.local]: ").strip() or "admin@kopo.local").lower()
        if not EMAIL_RE.match(email):
            print("  That email is not valid. Try again.")
    while not (len(password) >= 8 and re.search(r"[A-Za-z]", password) and re.search(r"\d", password)):
        if not interactive:
            fail("Admin password must be 8+ characters with a letter and a number (use --admin-password).")
        password = getpass.getpass("  Admin password (8+ chars, letters and a number; hidden): ")
        if not (len(password) >= 8 and re.search(r"[A-Za-z]", password) and re.search(r"\d", password)):
            print("  Use at least 8 characters, including a letter and a number.")
            password = ""
            continue
        if getpass.getpass("  Repeat the password: ") != password:
            print("  The passwords do not match. Try again.")
            password = ""
    return email, password


# ── 4. Run ───────────────────────────────────────────────────────────────────
def free_port(preferred: int) -> int:
    for port in range(preferred, preferred + 30):
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            if s.connect_ex(("127.0.0.1", port)) != 0:
                return port
    fail(f"No free port found between {preferred} and {preferred + 29}.")
    return preferred


def wait_until_up(url: str, proc: subprocess.Popen, seconds: int = 90) -> bool:
    end = time.time() + seconds
    while time.time() < end:
        if proc.poll() is not None:
            return False
        try:
            with urllib.request.urlopen(url, timeout=2) as r:
                if r.status == 200:
                    return True
        except OSError:
            time.sleep(0.7)
    return False


def main() -> None:
    ap = argparse.ArgumentParser(description="Start KOPO (backend + website) with one command.")
    ap.add_argument("--full", action="store_true", help="install the full ML requirements")
    ap.add_argument("--port", type=int, default=8000)
    ap.add_argument("--no-browser", action="store_true")
    ap.add_argument("--no-build", action="store_true")
    ap.add_argument("--admin-email")
    ap.add_argument("--admin-password")
    args = ap.parse_args()

    os.chdir(ROOT)
    py = ensure_venv(args.full)
    ensure_site(args.no_build)
    DATA.mkdir(exist_ok=True)

    cfg = read_config()
    changed = False
    if len(cfg.get("KOPO_AUTH_SECRET", "")) < 32:
        cfg["KOPO_AUTH_SECRET"] = secrets.token_urlsafe(48)
        changed = True
    cfg.setdefault("DATABASE_URL", "sqlite+aiosqlite:///./data/alerts.db")

    env = os.environ.copy()
    env.update(cfg)
    if not admin_exists(db_path(cfg)):
        email, password = ask_admin(args.admin_email, args.admin_password)
        env["KOPO_ADMIN_EMAIL"], env["KOPO_ADMIN_PASSWORD"] = email, password  # this run only
        cfg["KOPO_ADMIN_EMAIL"] = email  # remembered for reference; the password is not
        changed = True
    else:
        env.pop("KOPO_ADMIN_PASSWORD", None)
    if changed:
        write_config(cfg)

    port = free_port(args.port)
    url = f"http://127.0.0.1:{port}"
    say(f"Starting KOPO on {url} ...")
    proc = subprocess.Popen(
        [str(py), "-m", "uvicorn", "src.api.main:app", "--host", "127.0.0.1", "--port", str(port)],
        cwd=ROOT, env=env,
    )
    try:
        if not wait_until_up(f"{url}/api/health", proc):
            proc.terminate()
            fail("The server did not start. Read the messages above for the reason.")
        say("")
        say(f"KOPO is running:  {url}")
        if cfg.get("KOPO_ADMIN_EMAIL"):
            say(f"Admin sign-in:    {cfg['KOPO_ADMIN_EMAIL']} (the password you chose)")
        say("Anyone can also click 'Sign up' to create a User account.")
        say("Keep this window open. Press Ctrl+C to stop KOPO.")
        if not args.no_browser:
            webbrowser.open(url)
        proc.wait()
    except KeyboardInterrupt:
        say("Stopping KOPO...")
        proc.terminate()
        try:
            proc.wait(timeout=10)
        except subprocess.TimeoutExpired:
            proc.kill()


if __name__ == "__main__":
    main()
