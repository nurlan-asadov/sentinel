# Build with: python -m PyInstaller --noconfirm Sentinel.spec
from PyInstaller.utils.hooks import collect_submodules, copy_metadata
import os
from pathlib import Path
metadata = []
for package in ['psutil', 'PySide6-Essentials', 'shiboken6', 'keyring', 'jaraco.classes', 'jaraco.context', 'jaraco.functools', 'more-itertools', 'pywin32-ctypes']:
    metadata += copy_metadata(package)
a = Analysis(['run_sentinel.py'], pathex=[SPECPATH], binaries=[], datas=metadata,
    hiddenimports=collect_submodules('keyring.backends.Windows'),
    hookspath=[], runtime_hooks=[], excludes=['PySide6.QtWebEngineCore', 'PySide6.QtWebEngineWidgets'], noarchive=False)
# Qt 6.12 uses Windows' unversioned ICU API. Build environments may have a
# different icuuc.dll on PATH (with only version-suffixed symbols). Do not bundle
# that incompatible external copy; Windows 11 supplies the matching system API.
a.binaries = [entry for entry in a.binaries
    if Path(entry[0]).name.casefold() not in {'icuuc.dll', 'icudt78.dll'}]
pyz = PYZ(a.pure)
exe = EXE(pyz, a.scripts, [], exclude_binaries=True, name='Sentinel', debug=False,
    bootloader_ignore_signals=False, strip=False, upx=False, console=bool(os.getenv('SENTINEL_BUILD_CONSOLE')), uac_admin=False)
coll = COLLECT(exe, a.binaries, a.datas, strip=False, upx=False, name='Sentinel')
