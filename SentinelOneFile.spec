# Build with: python -m PyInstaller --clean --noconfirm SentinelOneFile.spec
from PyInstaller.utils.hooks import collect_submodules, copy_metadata
import os
from pathlib import Path

metadata = []
for package in ['psutil', 'PySide6-Essentials', 'shiboken6', 'keyring', 'jaraco.classes',
                'jaraco.context', 'jaraco.functools', 'more-itertools', 'pywin32-ctypes']:
    metadata += copy_metadata(package)

a = Analysis(['run_sentinel.py'], pathex=[SPECPATH], binaries=[], datas=metadata,
    hiddenimports=collect_submodules('keyring.backends.Windows'),
    hookspath=[], runtime_hooks=[],
    excludes=['PySide6.QtWebEngineCore', 'PySide6.QtWebEngineWidgets'], noarchive=False)

# Qt 6.12 uses Windows' unversioned ICU API. Do not bundle an incompatible
# versioned ICU DLL that might exist on the build runner's PATH.
a.binaries = [entry for entry in a.binaries
    if Path(entry[0]).name.casefold() not in {'icuuc.dll', 'icudt78.dll'}]

pyz = PYZ(a.pure)
exe = EXE(pyz, a.scripts, a.binaries, a.datas, [], name='Sentinel', debug=False,
    bootloader_ignore_signals=False, strip=False, upx=False,
    console=bool(os.getenv('SENTINEL_BUILD_CONSOLE')), uac_admin=False,
    disable_windowed_traceback=False, argv_emulation=False, target_arch=None,
    codesign_identity=None, entitlements_file=None)

