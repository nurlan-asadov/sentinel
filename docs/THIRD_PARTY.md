# Third-party components

The Sentinel source is MIT licensed. Dependencies retain their own licenses.
The one-folder binary must be distributed intact so dynamically linked Qt libraries can be replaced as permitted under their licenses. Qt is not statically linked and no commercial Qt modules are requested.

| Component | Upstream license / reference |
|---|---|
| Python | PSF License: https://docs.python.org/3/license.html |
| psutil | BSD-3-Clause: https://github.com/giampaolo/psutil |
| PySide6 Essentials / Shiboken | LGPLv3/GPLv3 or commercial: https://doc.qt.io/qtforpython-6/licenses.html |
| Qt modules and plugins | Upstream Qt licensing, including module/third-party notices: https://doc.qt.io/qt-6/licenses.html |
| keyring and jaraco dependencies | MIT-family licenses, see installed distribution metadata: https://github.com/jaraco/keyring |
| pywin32-ctypes | BSD-3-Clause: https://github.com/enthought/pywin32-ctypes |
| PyInstaller bootloader | GPL with distribution exception: https://pyinstaller.org/en/stable/license.html |
| OpenSSL | Apache-2.0 / upstream version-specific notices: https://www.openssl.org/source/license.html |

The spec copies distribution metadata/license files for the direct runtime dependencies. Review upstream notices for your exact binary distribution and signing/redistribution requirements. The lock records the validation environment, including test/build dependencies; it is not a promise of indefinite support or a vulnerability audit.
