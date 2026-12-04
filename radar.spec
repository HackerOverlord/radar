# PyInstaller recipe for Radar.exe. Built by build_windows.bat. You don't run this directly.
from PyInstaller.utils.hooks import collect_submodules, copy_metadata

import os

datas = [
    ("radar/templates", "radar/templates"),
    ("radar/static", "radar/static"),
]
if os.path.exists(".env.example"):  # optional: only used to create .env on a brand-new install
    datas.append((".env.example", "."))
for pkg in ("apscheduler", "flask", "pywebpush", "py_vapid", "feedparser"):
    try:
        datas += copy_metadata(pkg)
    except Exception:
        pass

hidden = collect_submodules("radar") + collect_submodules("apscheduler") + [
    "pystray._win32", "PIL.Image", "waitress", "ddgs", "zoneinfo", "tzdata",
]

a = Analysis(["Radar.py"], pathex=["."], datas=datas, hiddenimports=hidden, excludes=["tkinter", "pytest"])
pyz = PYZ(a.pure)
exe = EXE(pyz, a.scripts, [], exclude_binaries=True, name="Radar", console=False,
          icon="radar/static/icon.ico", upx=False)
coll = COLLECT(exe, a.binaries, a.datas, name="Radar", upx=False)
