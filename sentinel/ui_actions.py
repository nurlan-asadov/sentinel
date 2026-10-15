"""Existing investigation actions, separated from presentation during the UI redesign."""
from __future__ import annotations
import json
import os
from pathlib import Path
from PySide6.QtCore import QTimer, Qt
from PySide6.QtWidgets import QApplication, QFileDialog, QMessageBox
from .intel import Reputation, get_secret, set_secret, request_json
from .reports import report, export, redact_for_ai, ai_analyze
from .storage import Store
from .windows import defender_scan, inspect_file


class ActionsMixin:
    def process_from(self, row):
        return row.get("process") or row.get("payload", {}).get("process", {})

    def inspect_selected(self, table):
        row = self.selected(table); p = self.process_from(row)
        if not p.get("path"):
            self.notice("Executable path is unavailable for this record.", "info")
            return
        pk = row.get("process_key", f'{p["pid"]}:{p["started"]}')
        def work():
            result = inspect_file(p["path"])
            db = Store(self.directory / "sentinel.db")
            try:
                db.event("file_investigation", result, pk)
                db.db.commit()
            finally:
                db.close()
            file_key = None
            try:
                stat = Path(result["path"]).stat()
                identity = result.get("file_identity", {})
                if (stat.st_dev, stat.st_ino, stat.st_size, stat.st_mtime_ns) == (identity.get("device"), identity.get("file_id"), identity.get("size"), identity.get("modified_ns")):
                    file_key = (os.path.normcase(os.path.abspath(result["path"])), stat.st_dev, stat.st_ino, stat.st_size, stat.st_mtime_ns)
            except (OSError, ValueError):
                pass
            self.engine.enrichments.put_nowait((pk, result, file_key) if file_key is not None else (pk, result))
            return result
        self.job(work, lambda result: self.show_result(result, context=row))

    def open_folder(self, table):
        p = self.process_from(self.selected(table)).get("path")
        if p and Path(p).is_file():
            os.startfile(str(Path(p).resolve().parent))
        else:
            self.notice("Executable folder is unavailable; the process may have exited.", "info")

    def scan_selected(self):
        p = self.process_from(self.selected(self.tables["processes"]))
        path = p.get("path")
        if path and QMessageBox.question(self, "Microsoft Defender scan", "Request a custom scan of this exact file?\n"+path+"\nDefender may remediate according to its existing policy.") == QMessageBox.Yes:
            def work():
                db = Store(self.directory / "sentinel.db")
                try:
                    db.audit("defender_scan_requested", {"path": path}); db.db.commit()
                    return defender_scan(path)
                finally:
                    db.close()
            self.job(work, lambda result: self.show_result(result, context={"process": p, "source": "Defender request"}))

    def lookup_selected(self):
        self.lookup_ip(self.selected(self.tables["connections"]).get("remote_ip", ""))

    def lookup_ip(self, ip):
        import ipaddress
        try:
            ipaddress.ip_address(ip)
        except ValueError:
            self.notice("Select a remote connection or enter one valid IP address.", "error"); return
        if self.config.external_enabled and (self.config.vt_enabled or self.config.abuse_enabled):
            sources = ", ".join(s for s, enabled in [("VirusTotal", self.config.vt_enabled), ("AbuseIPDB", self.config.abuse_enabled)] if enabled)
            if QMessageBox.question(self, "External lookup disclosure", f"Send this single public IP to {sources}?\n{ip}\nAlso sends the API key and normal request metadata. Private IPs stay local. No files or history are uploaded.") != QMessageBox.Yes:
                return
        cfg = self.config
        def work():
            db = Store(self.directory / "sentinel.db")
            try:
                result = Reputation(db, cfg, self.directory).lookup(ip)
                # Retain local hits and failures as investigation evidence, not just successful cache entries.
                db.event("reputation_lookup", {"ip": ip, "results": result})
                db.db.commit()
                return result
            finally:
                db.close()
        self.job(work, lambda result: self.show_result(result, context={"indicator": ip, "source": "manual_lookup"}))

    def status_selected(self, status):
        row = self.selected(self.tables["alerts"])
        if row.get("id"):
            self.db.set_status(row["id"], status); self.db.db.commit(); self.refresh_history()
            self.notice("Alert marked " + status.replace("_", " ") + ".")

    def suppress_selected(self):
        row = self.selected(self.tables["alerts"])
        if row.get("process_key"):
            self.db.suppress(row["process_key"]); self.db.db.commit(); self.refresh_history()
            self.notice("Process identity suppressed for 24 hours. Existing alerts remain in history.")

    def report_args(self):
        start, end = self.range_start.dateTime().toSecsSinceEpoch(), self.range_end.dateTime().toSecsSinceEpoch()
        if start > end:
            raise ValueError("Start time must precede end time")
        selected = None
        if self.only_selected.isChecked():
            table = self.tables["alerts"]
            selected = [table.item(i.row(), 0).data(Qt.UserRole)["id"] for i in table.selectionModel().selectedRows()]
            if not selected:
                raise ValueError("Select alert rows on the Alerts page first")
        return start, end, selected

    def export_report(self):
        try:
            args = self.report_args()
        except ValueError as exc:
            self.notice(str(exc), "error"); return
        formats = {"JSON": ("json", "JSON (*.json)"), "CSV": ("csv", "CSV (*.csv)"),
                   "HTML": ("html", "HTML (*.html)"), "Markdown": ("md", "Markdown (*.md)")}
        extension, selected_filter = formats[self.export_format.currentText()]
        path, chosen_filter = QFileDialog.getSaveFileName(self, "Export report", "sentinel-report." + extension,
            "JSON (*.json);;CSV (*.csv);;HTML (*.html);;Markdown (*.md)", selected_filter)
        if not path:
            return
        if not Path(path).suffix:
            selected_extension = next((ext for ext, description in formats.values() if description == chosen_filter), extension)
            path += "." + selected_extension
        self.export_status.setText("Export running in the background.")
        def work():
            db = Store(self.directory / "sentinel.db")
            try:
                data = report(db, *args)
                export(data, Path(path))
                return {"saved": path}
            except Exception as exc:
                return {"export_error": str(exc)}
            finally:
                db.close()
        self.job(work, self.show_result)

    def preview_ai(self):
        try:
            args = self.report_args()
        except ValueError as exc:
            self.notice(str(exc), "error"); return
        def work():
            db = Store(self.directory / "sentinel.db")
            try:
                return redact_for_ai(report(db, *args))
            finally:
                db.close()
        def done(data):
            self.preview_data = data
            self.ai_preview.setPlainText(json.dumps(data, indent=2))
            self.report_tabs.setCurrentIndex(1)
            self.ai_send.setEnabled(self.config.ai_enabled)
        self.job(work, done)

    def send_ai(self):
        if not self.config.ai_enabled or self.preview_data is None:
            self.notice("Enable AI in Settings, restart, then generate a payload preview first.", "info"); return
        if QMessageBox.question(self, "Explicit AI consent", "Send exactly the redacted preview, model name, and instruction messages to:\n"+self.config.ai_endpoint+"\nThe provider also sees your IP and API key. Continue?") != QMessageBox.Yes:
            return
        cfg, preview = self.config, self.preview_data
        self.job(lambda: ai_analyze(cfg, preview, get_secret("ai"), request_json), lambda data: self.ai_preview.setPlainText(json.dumps(data, indent=2, ensure_ascii=True)))

    def open_logs(self):
        # Constant system executable; no selected evidence enters the command.
        path = Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32/eventvwr.msc"
        if path.exists():
            os.startfile(str(path))

    def save_key(self):
        provider, value = self.key_provider.currentText(), self.key_value.text()
        self.key_value.clear()
        self.job(lambda: set_secret(provider, value), lambda _: self.notice("Credential Manager updated."))

    def closeEvent(self, event):
        if (not self.closing and not self.exit_requested and self.config.close_to_tray
                and self.tray_available):
            self.hide()
            event.ignore()
            return
        if not self.closing:
            self.closing = True
            self.history_timer.stop()
            self.freshness_timer.stop()
            self.engine.stop()
            self.pool.shutdown(wait=False, cancel_futures=True)
            self.statusBar().showMessage("Stopping workers and closing local database.")
        alive = any(t and t.is_alive() for t in (self.engine.thread, self.engine.sysmon_thread, self.engine.metadata_thread))
        if alive or self.pending:
            event.ignore()
            QTimer.singleShot(250, self.close)
            return
        self.db.close()
        event.accept()
        QApplication.quit()

