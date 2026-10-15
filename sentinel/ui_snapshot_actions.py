"""UI actions freeze export scope before opening a save dialog, then write off-thread."""
from __future__ import annotations
import copy
import time
from datetime import datetime
from pathlib import Path
from PySide6.QtWidgets import QFileDialog
from .snapshots import network_snapshot,dns_snapshot,export_snapshot,read_dns,enrich_dns
from .storage import Store


class SnapshotActions:
    def connection_filters(self):
        return {'protocol':self.protocol.currentText(),'status':self.connection_status.currentText(),
            'scope':self.connection_scope.currentText(),'search':self.tables['connections'].search.text()}

    def dns_time_range(self):
        end=time.time();seconds=self.dns_period.currentData()
        return (end-seconds if seconds is not None else 0),end

    def refresh_connections(self):
        self.engine.request_refresh()
        self.connections_stamp.setText('Refresh requested — waiting for the collector…')
        self.notice('Connection refresh requested. Monitoring continues.','info')

    def refresh_active(self):
        if self.nav.currentRow() in (0,1):self.refresh_connections()
        else:self.refresh_history()

    def snapshot_path(self,kind):
        filename=f'sentinel_{kind}_{datetime.now():%Y-%m-%d_%H-%M}.csv'
        path,chosen=QFileDialog.getSaveFileName(self,'Export '+kind.replace('_',' '),filename,'CSV (*.csv);;JSON (*.json)','CSV (*.csv)')
        if path and not Path(path).suffix:path+='.json' if chosen=='JSON (*.json)' else '.csv'
        return Path(path) if path else None

    def export_connections(self,force_all=False):
        if 'time' not in self.state:
            self.notice('No collector snapshot is available yet.','info');return
        if self.pending>=2:
            self.notice('Background tasks are busy. Try exporting again after a task completes.','info');return
        # Freeze the entire collector state, not table selection, viewport, sorting or a page of rows.
        state=copy.deepcopy(self.state);filters=self.connection_filters()
        dns=copy.deepcopy(self.dns_correlation_records)
        filtered=not force_all and self.connection_export_scope.currentIndex()==1
        path=self.snapshot_path('connections')
        if path is None:return
        self.snapshot_status.setText('Exporting the captured connection snapshot…')
        def work():
            try:
                data=network_snapshot(state,filters,dns,filtered)
                export_snapshot(data,path)
                return {'snapshot_saved':str(path),'count':data['record_count'],'kind':'connections','scope':data['scope']}
            except Exception as exc:return {'snapshot_error':str(exc),'kind':'connections'}
        self.job(work,self.snapshot_result)

    def export_dns(self,force_all=False,report_range=False):
        if self.pending>=2:
            self.notice('Background tasks are busy. Try exporting again after a task completes.','info');return
        start,end=(self.range_start.dateTime().toSecsSinceEpoch(),self.range_end.dateTime().toSecsSinceEpoch()) if report_range else self.dns_time_range()
        if start>end:self.notice('Start time must precede end time.','error');return
        domain='' if force_all or self.dns_export_scope.currentIndex()==0 else self.tables['dns'].search.text().strip()
        cutoff=self.dns_max_event_id
        loaded_at=self.dns_loaded_at
        risks={r['process_key']:copy.deepcopy(r) for r in self.state.get('processes',[])}
        if loaded_at is None:self.notice('DNS history is not loaded yet. Refresh it first.','info');return
        path=self.snapshot_path('dns')
        if path is None:return
        self.dns_export_status.setText('Exporting all retained DNS observations in the chosen range…')
        def work():
            db=None
            try:
                db=Store(self.directory/'sentinel.db')
                records=enrich_dns(read_dns(db,start,end,max_event_id=cutoff,domain=domain),risks)
                data=dns_snapshot(records,start,end,loaded_at,cutoff,domain);export_snapshot(data,path)
                return {'snapshot_saved':str(path),'count':len(records),'kind':'dns','scope':data['scope']}
            except Exception as exc:return {'snapshot_error':str(exc),'kind':'dns'}
            finally:
                if db:db.close()
        self.job(work,self.snapshot_result)

    def snapshot_result(self,result):
        target=self.snapshot_status if result.get('kind')=='connections' else self.dns_export_status
        if result.get('snapshot_error'):
            text='Export failed: '+result['snapshot_error'];target.setText(text);self.notice(text,'error');return
        text=f"Exported {result['count']:,} {result['kind']} — {result['snapshot_saved']}"
        target.setText(text);self.export_status.setText(text);self.notice(text)
