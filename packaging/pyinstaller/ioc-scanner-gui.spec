# PyInstaller spec for the desktop GUI (a one-folder build: it starts faster than one-file,
# and the Inno Setup installer packs the folder). Build from the repo root:
#
#     uv sync --group build --extra gui
#     uv run pyinstaller --noconfirm --clean packaging/pyinstaller/ioc-scanner-gui.spec
#
# Output: dist/IOC Scanner/IOC Scanner.exe
# ruff: noqa

from pathlib import Path

from PyInstaller.utils.hooks import collect_data_files, collect_submodules, copy_metadata

ROOT = Path(SPECPATH).resolve().parent.parent  # noqa: F821 (SPECPATH is set by PyInstaller)
NAME = "IOC Scanner"

datas = []
datas += collect_data_files("ioc_scanner")  # default_rules.toml, the icon
datas += collect_data_files("tldextract")  # the bundled Public Suffix List snapshot
datas += copy_metadata("ioc-scanner")
datas += copy_metadata("keyring")  # keyring finds its backends through entry points

hiddenimports = collect_submodules("keyring.backends") + collect_submodules("ioc_scanner")

# Qt modules the app never uses; leaving them out keeps the install small.
excludes = [
    "tkinter",
    "mypy",  # pulled in through pydantic's optional mypy plugin
    "pydantic.mypy",
    "PySide6.QtNetwork",
    "PySide6.QtQml",
    "PySide6.QtQuick",
    "PySide6.QtQuickWidgets",
    "PySide6.QtQuickControls2",
    "PySide6.QtOpenGL",
    "PySide6.QtOpenGLWidgets",
    "PySide6.QtPdf",
    "PySide6.QtSql",
    "PySide6.QtTest",
    "PySide6.QtDesigner",
    "PySide6.QtHelp",
    "PySide6.QtUiTools",
    "PySide6.QtXml",
    "PySide6.QtConcurrent",
    "PySide6.QtDBus",
    "PySide6.QtPrintSupport",
    "PySide6.QtSvgWidgets",
]

a = Analysis(  # noqa: F821
    [str(ROOT / "packaging" / "pyinstaller" / "gui_entry.py")],
    pathex=[str(ROOT / "src")],
    datas=datas,
    hiddenimports=hiddenimports,
    excludes=excludes,
    noarchive=False,
)
# The software OpenGL fallback (20 MB) is only for Qt Quick/OpenGL, which a widgets app
# doesn't use; Qt's own translations aren't needed for an English UI.
a.binaries = [b for b in a.binaries if "opengl32sw" not in b[0].lower()]
a.datas = [d for d in a.datas if "translations" not in d[0].replace("\\", "/").split("/")]
pyz = PYZ(a.pure)  # noqa: F821

exe = EXE(  # noqa: F821
    pyz,
    a.scripts,
    [],
    exclude_binaries=True,
    name=NAME,
    icon=str(ROOT / "packaging" / "windows" / "ioc-scanner.ico"),
    version=str(ROOT / "build" / "version_info.txt") if (ROOT / "build" / "version_info.txt").exists() else None,
    console=False,
    upx=False,
)

coll = COLLECT(  # noqa: F821
    exe,
    a.binaries,
    a.datas,
    strip=False,
    upx=False,
    name=NAME,
)
