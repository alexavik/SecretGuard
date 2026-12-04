# Installation & Platform Guide

SecretGuard is designed for cross-platform local-first operation across **Android Termux (ARM64)**, **Windows 10/11 (PowerShell)**, and **Linux distributions** (Ubuntu, Debian, Kali Linux, Fedora, Arch).

> **Verification Status**:
> - **Android Termux (ARM64)**: Directly built, installed, and verified (Python 3.14.10, Node v26.13.1, pnpm 12.22.0).
> - **Windows 10/11 & Desktop Linux**: Engineered with cross-platform Python (`pathlib`, `colorama`, SQLite, GitPython) and GitHub Actions CI (`ubuntu-latest`), but not directly executed on physical Windows or desktop Linux hosts in this build environment.

---

## 1. Android Termux (ARM64)

### Prerequisites
Ensure Termux has `python`, `git`, `nodejs`, `pnpm`, and `clang` available:

```bash
pkg update
pkg install python git nodejs clang
npm install -g pnpm
```

### Setup & Installation

```bash
git clone https://github.com/alexavik/SecretGuard.git
cd SecretGuard

python3 -m venv .venv
source .venv/bin/activate
pip install --upgrade pip wheel setuptools
pip install -e ".[dev]"
```

> **Note on Termux ARM64 Compatibility**: `SecretGuard` pins `pydantic>=1.10.17,<2.0.0` and `fastapi>=0.115.0,<0.116.0` because `pydantic-core` v2 requires a Rust toolchain (`rustc`/`maturin`) without prebuilt Android ARM64 wheels on PyPI. Similarly, the dashboard uses Tailwind CSS v3 (pure JS) instead of native Oxide binaries.

### Optional Dashboard Frontend Build

```bash
cd frontend
pnpm install
pnpm approve-builds -y esbuild
pnpm build
cd ..
```

### Launch

```bash
source .venv/bin/activate
secretguard doctor
secretguard scan .
secretguard dashboard
# Open http://127.0.0.1:8000 in your mobile browser
```

### Troubleshooting (Termux)
- **`esbuild` ignored build scripts**: Run `pnpm approve-builds -y esbuild` inside `frontend/`.
- **Slow `pyyaml` install**: Ensure `clang` is installed so `pyyaml` compiles cleanly, or use `pip install --no-build-isolation`.

### Uninstall (Termux)

```bash
deactivate 2>/dev/null || true
cd ..
rm -rf SecretGuard
```

---

## 2. Windows 10 / 11 (PowerShell)

### Prerequisites
- Python 3.11+ (from python.org or `winget install Python.Python.3.12`)
- Git for Windows (`winget install Git.Git`)
- Optional for frontend development: Node.js 20+ and `pnpm` (`corepack enable`)

### Setup & Installation

```powershell
git clone https://github.com/alexavik/SecretGuard.git
cd SecretGuard

python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip wheel setuptools
pip install -e ".[dev]"
```

*(If PowerShell blocks script execution, run `Set-ExecutionPolicy -Scope CurrentUser RemoteSigned` first.)*

### Optional Dashboard Frontend Build

```powershell
cd frontend
pnpm install
pnpm build
cd ..
```

### Launch

```powershell
.\.venv\Scripts\Activate.ps1
secretguard doctor
secretguard scan .
secretguard dashboard
# Open http://127.0.0.1:8000 in Edge or Chrome
```

### Troubleshooting (Windows)
- **Terminal colors / UTF-8**: SecretGuard initializes `colorama.just_fix_windows_console()` and UTF-8 stream encoding automatically on startup.
- **Pre-commit hooks**: Run `secretguard hook install` inside Git Bash or ensure `secretguard.exe` is on PATH when committing.

### Uninstall (Windows)

```powershell
deactivate
cd ..
Remove-Item -Recurse -Force SecretGuard
```

---

## 3. Linux Terminal (Ubuntu / Debian / Kali / Fedora)

### Prerequisites
Ubuntu / Debian / Kali:
```bash
sudo apt update && sudo apt install -y python3 python3-venv python3-pip git nodejs npm
sudo npm install -g pnpm
```

Fedora:
```bash
sudo dnf install -y python3 python3-pip git nodejs npm
sudo npm install -g pnpm
```

### Setup & Installation

```bash
git clone https://github.com/alexavik/SecretGuard.git
cd SecretGuard

python3 -m venv .venv
source .venv/bin/activate
pip install --upgrade pip wheel setuptools
pip install -e ".[dev]"
```

### Optional Dashboard Frontend Build

```bash
cd frontend
pnpm install
pnpm build
cd ..
```

### Launch

```bash
source .venv/bin/activate
secretguard doctor
secretguard scan .
secretguard dashboard
# Open http://127.0.0.1:8000
```

### Troubleshooting (Linux)
- **`python3-venv` missing on Debian/Ubuntu**: Install `sudo apt install python3-venv`.
- **SQLite file permissions**: Ensure the directory holding `secretguard.db` is writable, or set `SECRETGUARD_DB_URL=sqlite:////tmp/secretguard.db`.

### Uninstall (Linux)

```bash
deactivate 2>/dev/null || true
cd ..
rm -rf SecretGuard
```

---

## 4. Docker (Optional)

```bash
cp .env.example .env
SCAN_WORKSPACE=/path/to/your/project docker compose up --build
```
The dashboard is bound to `127.0.0.1:8000` by default.
