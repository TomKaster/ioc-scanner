"""Build the Windows GUI: the PyInstaller folder, a smoke test of the built .exe, and (when Inno
Setup's ISCC is available) the installer. Run from the repo root on Windows:

    uv sync --group build --extra gui
    uv run python packaging/build_windows.py

Outputs: ``dist/IOC Scanner/`` and ``dist/installer/ioc-scanner-gui-<version>-setup.exe``.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
APP_NAME = "IOC Scanner"
SPEC = ROOT / "packaging" / "pyinstaller" / "ioc-scanner-gui.spec"
ISS = ROOT / "packaging" / "windows" / "ioc-scanner.iss"
DIST = ROOT / "dist"
BUILD = ROOT / "build"


def version() -> str:
    text = (ROOT / "src" / "ioc_scanner" / "__init__.py").read_text(encoding="utf-8")
    match = re.search(r'__version__ = "([^"]+)"', text)
    if not match:
        raise SystemExit("can't find __version__")
    return match.group(1)


def numeric(ver: str) -> tuple[int, int, int, int]:
    parts = [int(p) for p in re.findall(r"\d+", ver.split("+")[0])[:3]]
    while len(parts) < 4:
        parts.append(0)
    return parts[0], parts[1], parts[2], parts[3]


def write_version_info(ver: str) -> None:
    nums = numeric(ver)
    BUILD.mkdir(exist_ok=True)
    (BUILD / "version_info.txt").write_text(
        f"""VSVersionInfo(
  ffi=FixedFileInfo(filevers={nums}, prodvers={nums}, mask=0x3f, flags=0x0, OS=0x40004,
    fileType=0x1, subtype=0x0, date=(0, 0)),
  kids=[
    StringFileInfo([StringTable('040904B0', [
      StringStruct('CompanyName', 'ioc-scanner contributors'),
      StringStruct('FileDescription', '{APP_NAME}'),
      StringStruct('FileVersion', '{ver}'),
      StringStruct('InternalName', 'ioc-scanner-gui'),
      StringStruct('LegalCopyright', 'MIT License'),
      StringStruct('OriginalFilename', '{APP_NAME}.exe'),
      StringStruct('ProductName', '{APP_NAME}'),
      StringStruct('ProductVersion', '{ver}')])]),
    VarFileInfo([VarStruct('Translation', [1033, 1200])])
  ]
)
""",
        encoding="utf-8",
    )


def pyinstaller() -> Path:
    subprocess.run(
        [sys.executable, "-m", "PyInstaller", "--noconfirm", "--clean", str(SPEC)],
        cwd=ROOT,
        check=True,
    )
    exe = DIST / APP_NAME / f"{APP_NAME}.exe"
    if not exe.exists():
        raise SystemExit(f"build produced no {exe}")
    return exe


def smoke_test(exe: Path, ver: str) -> dict[str, object]:
    """Start the built app offscreen, in a throwaway data folder, and check what it reports."""
    with tempfile.TemporaryDirectory() as tmp:
        out = Path(tmp) / "smoke.json"
        env = dict(os.environ)
        env.update(
            QT_QPA_PLATFORM="offscreen",
            IOC_SCANNER_DB=str(Path(tmp) / "db.sqlite3"),
            IOC_SCANNER_CONFIG=str(Path(tmp) / "config.toml"),
            IOC_SCANNER_CACHE_DIR=str(Path(tmp) / "cache"),
        )
        subprocess.run([str(exe), "--smoke-test", str(out)], env=env, check=True, timeout=120)
        facts = json.loads(out.read_text(encoding="utf-8"))
    problems = []
    if facts.get("version") != ver:
        problems.append(f"version {facts.get('version')} != {ver}")
    if not facts.get("rules"):
        problems.append("no verdict rules loaded")
    if "virustotal" not in facts.get("sources", []):
        problems.append("sources missing")
    if str(facts.get("keyring", "")).startswith(("unavailable", "fail", "Keyring")):
        problems.append(f"no usable keyring backend: {facts.get('keyring')}")
    if facts.get("tls") != "truststore._api":
        problems.append(f"not using the OS certificate store: {facts.get('tls')}")
    if not facts.get("icon"):
        problems.append("window icon missing")
    if problems:
        raise SystemExit("smoke test failed: " + "; ".join(problems))
    return facts


def find_iscc() -> str | None:
    found = shutil.which("iscc") or shutil.which("ISCC")
    if found:
        return found
    for base in (os.environ.get("PROGRAMFILES(X86)"), os.environ.get("PROGRAMFILES")):
        if base:
            candidate = Path(base) / "Inno Setup 6" / "ISCC.exe"
            if candidate.exists():
                return str(candidate)
    local = os.environ.get("LOCALAPPDATA")
    if local:
        candidate = Path(local) / "Programs" / "Inno Setup 6" / "ISCC.exe"
        if candidate.exists():
            return str(candidate)
    return None


def installer(ver: str) -> Path | None:
    iscc = find_iscc()
    if iscc is None:
        print("Inno Setup (ISCC.exe) not found: skipping the installer.")
        return None
    subprocess.run(
        [
            iscc,
            f"/DAppVersion={ver}",
            f"/DSourceDir={DIST / APP_NAME}",
            f"/DOutputDir={DIST / 'installer'}",
            str(ISS),
        ],
        cwd=ROOT,
        check=True,
    )
    setup = DIST / "installer" / f"ioc-scanner-gui-{ver}-setup.exe"
    if not setup.exists():
        raise SystemExit(f"ISCC produced no {setup}")
    return setup


def main() -> int:
    if sys.platform != "win32":
        print("This builds the Windows app; run it on Windows.", file=sys.stderr)
        return 1
    ver = version()
    write_version_info(ver)
    exe = pyinstaller()
    facts = smoke_test(exe, ver)
    size = sum(f.stat().st_size for f in exe.parent.rglob("*") if f.is_file())
    print(f"built {exe} ({size / 1e6:.0f} MB); smoke test: {json.dumps(facts)}")
    setup = installer(ver)
    if setup is not None:
        print(f"installer: {setup} ({setup.stat().st_size / 1e6:.0f} MB)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
