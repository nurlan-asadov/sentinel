import argparse
import json
import logging
from logging.handlers import RotatingFileHandler
from pathlib import Path
import sys
from .config import Config, data_dir


def main():
    parser = argparse.ArgumentParser(description="Sentinel endpoint investigation")
    parser.add_argument("--data-dir", type=Path, default=data_dir())
    parser.add_argument("--diagnostic-seconds", type=int, default=0, help="Close after 1..300 seconds for startup diagnostics")
    args = parser.parse_args()
    if args.diagnostic_seconds and not 1 <= args.diagnostic_seconds <= 300:
        parser.error("Diagnostic duration must be 1..300 seconds")
    directory = args.data_dir.resolve()
    directory.mkdir(parents=True, exist_ok=True)
    from PySide6.QtWidgets import QApplication, QMessageBox
    from PySide6.QtNetwork import QLocalServer, QLocalSocket
    import hashlib
    app = QApplication(sys.argv)
    # Windows can hide the last visible window in the notification area.
    app.setQuitOnLastWindowClosed(False)
    # One monitor per data directory prevents duplicated flow observations.
    name = "sentinel-"+hashlib.sha256(str(directory).casefold().encode()).hexdigest()[:24]
    sock = QLocalSocket(); sock.connectToServer(name)
    if sock.waitForConnected(300):
        QMessageBox.information(None, "Sentinel already running", "This data directory already has a running Sentinel instance.")
        return 1
    server = QLocalServer(); QLocalServer.removeServer(name)
    if not server.listen(name):
        raise RuntimeError("Cannot acquire application instance lock")
    handler = RotatingFileHandler(directory / "sentinel.log", maxBytes=1024*1024, backupCount=2, encoding="utf-8")
    class JsonFormatter(logging.Formatter):
        def format(self, record):
            return json.dumps({"time": self.formatTime(record), "level": record.levelname,
                "event": record.getMessage(), "error_type": getattr(record, "error_type", "")})
    handler.setFormatter(JsonFormatter()); logging.getLogger("sentinel").addHandler(handler); logging.getLogger("sentinel").setLevel(logging.INFO)
    from .gui import configure_app, Window
    configure_app(app)
    try:
        config = Config.load(directory / "config.json")
        window = Window(config, directory)
    except Exception as exc:
        QMessageBox.critical(None, "Sentinel startup failed", str(exc))
        return 1
    window.show()
    if args.diagnostic_seconds:
        from PySide6.QtCore import QTimer
        QTimer.singleShot(args.diagnostic_seconds*1000, window.exit_application)
    result = app.exec()
    server.close()
    return result


if __name__ == "__main__":
    raise SystemExit(main())

