import csv
import json
import re
import time
from PySide6.QtWidgets import QPushButton
from test_ui_redesign import ui,settle,visible
from sentinel.snapshots import iso


def save_dialog(monkeypatch,path,callback=None):
    def save(*args,**kwargs):
        assert re.search(r'sentinel_(connections|dns)_\d{4}-\d{2}-\d{2}_\d{2}-\d{2}\.csv',args[2])
        if callback:callback()
        return str(path),'JSON (*.json)' if path.suffix=='.json' else 'CSV (*.csv)'
    monkeypatch.setattr('sentinel.ui_snapshot_actions.QFileDialog.getSaveFileName',save)


def test_seven_sections_and_preserved_advanced_tools(ui):
    w,app,_=ui
    assert w.stack.count()==7 and len(w.nav.buttons)==7
    assert [b.text() for b in w.nav.buttons]==['Overview','Network connections','DNS activity','Security alerts','Threat analysis','Reports','Settings']
    w.navigate('processes');assert w.nav.currentRow()==4 and w.analysis_tabs.currentIndex()==1
    w.navigate('intel');assert w.nav.currentRow()==4 and w.analysis_tabs.currentIndex()==2
    w.navigate('timeline');assert w.nav.currentRow()==5 and w.report_tabs.currentIndex()==2


def test_export_all_uses_collector_not_filtered_or_partial_table(ui,monkeypatch,tmp_path):
    w,app,state=ui;w.navigate('connections');w.protocol.setCurrentText('UDP')
    assert visible(w.tables['connections'])==1
    w.tables['connections'].setRowCount(1)  # Simulate a partial rendered table; collector still owns four sockets.
    path=tmp_path/'all.json';save_dialog(monkeypatch,path)
    w.export_all_button.click();settle(w,app)
    data=json.loads(path.read_text())
    assert data['record_count']==len(state['connections'])==4
    assert data['scope']=='all_collected_connections' and data['filters']=={}
    assert 'Exported 4 connections' in w.snapshot_status.text()


def test_export_only_filters_when_explicitly_selected(ui,monkeypatch,tmp_path):
    w,app,_=ui;w.navigate('connections')
    w.protocol.setCurrentText('TCP');w.connection_status.setCurrentText('ESTABLISHED');w.tables['connections'].search.setText('198.51.100.7')
    assert visible(w.tables['connections'])==1
    w.connection_export_scope.setCurrentIndex(1)
    path=tmp_path/'filtered.json';save_dialog(monkeypatch,path)
    w.export_all_button.click();settle(w,app);data=json.loads(path.read_text())
    assert data['record_count']==1 and data['connections'][0]['remote_ip']=='198.51.100.7'
    assert data['scope']=='filtered_results' and data['filters']['status']=='ESTABLISHED'


def test_snapshot_is_frozen_before_save_dialog_live_updates(ui,monkeypatch,tmp_path):
    w,app,state=ui;path=tmp_path/'frozen.json'
    save_dialog(monkeypatch,path,lambda:w.receive({**state,'time':state['time']+30,'connections':[]}))
    w.export_connections();settle(w,app);data=json.loads(path.read_text())
    assert len(w.state['connections'])==0 and data['record_count']==4
    assert data['collection_timestamp']==iso(state['time'])


def test_snapshot_error_is_visible_and_cancel_creates_nothing(ui,monkeypatch,tmp_path):
    w,app,_=ui
    monkeypatch.setattr('sentinel.ui_snapshot_actions.QFileDialog.getSaveFileName',lambda *a,**k:('',''))
    w.export_connections();assert w.pending==0
    path=tmp_path/'fail.csv';save_dialog(monkeypatch,path)
    def denied(*args):raise PermissionError('Synthetic permission failure')
    monkeypatch.setattr('sentinel.ui_snapshot_actions.export_snapshot',denied)
    w.export_connections();settle(w,app)
    assert 'Export failed' in w.snapshot_status.text() and w.notification.property('level')=='error'
    assert not path.exists()


def test_dns_export_includes_all_retained_records_beyond_view(ui,monkeypatch,tmp_path):
    w,app,_=ui;now=time.time()
    for i in range(2005):w.db.event('sysmon_22',{'fields':{'ProcessId':'111','QueryName':f'fixture{i}.test','QueryResults':'203.0.113.25'}},'111:1',now-1)
    w.db.db.commit();w.navigate('dns');settle(w,app)
    assert w.tables['dns'].rowCount()==2000 and w.dns_total==2006
    w.tables['dns'].search.setText('example.test')
    path=tmp_path/'dns.csv';save_dialog(monkeypatch,path)
    w.export_dns_button.click();settle(w,app)
    rows=list(csv.DictReader(path.open(encoding='utf-8-sig',newline='')))
    assert len(rows)==2006 and all(r['record_type']=='dns_observation' for r in rows)
    assert all(r['query_type']=='' for r in rows)


def test_dns_time_domain_filter_and_unknown_type(ui,monkeypatch,tmp_path):
    w,app,_=ui;now=time.time()
    w.db.event('sysmon_22',{'fields':{'QueryName':'other.test','QueryResults':'2001:db8::2'}},stamp=now-1)
    w.db.event('sysmon_22',{'fields':{'QueryName':'old.test'}},stamp=now-86400*3);w.db.db.commit()
    w.navigate('dns');w.dns_period.setCurrentIndex(0);settle(w,app)
    assert w.dns_total==2
    table=w.tables['dns'];table.search.setText('example.test');assert visible(table)==1
    w.dns_export_scope.setCurrentIndex(1);path=tmp_path/'dns-filtered.json';save_dialog(monkeypatch,path)
    w.export_dns();settle(w,app);data=json.loads(path.read_text())
    assert data['record_count']==1 and data['dns_observations'][0]['domain']=='example.test'
    assert data['dns_observations'][0]['query_type'] is None
    assert data['dns_observations'][0]['security_indicator'] is None


def test_network_refresh_reaches_collector_request(ui,monkeypatch):
    w,app,_=ui;calls=[];monkeypatch.setattr(w.engine,'request_refresh',lambda:calls.append(True))
    w.navigate('connections');w.refresh_connections()
    assert calls==[True] and 'Refresh requested' in w.connections_stamp.text()


def test_reports_connection_export_delegates_to_same_all_snapshot(ui,monkeypatch,tmp_path):
    w,app,_=ui;w.connection_export_scope.setCurrentIndex(1);w.protocol.setCurrentText('UDP');w.navigate('reports')
    path=tmp_path/'report-snapshot.json';save_dialog(monkeypatch,path)
    button=next(b for b in w.pages['reports'].findChildren(QPushButton) if b.text()=='Export current connections')
    button.click();settle(w,app)
    assert json.loads(path.read_text())['record_count']==4


def test_overview_short_lists_show_whole_rows(ui):
    w,app,_=ui;w.navigate('overview');app.processEvents()
    for key in ('overview','recent'):
        table=w.tables[key]
        assert table.viewport().height()>=table.rowCount()*table.verticalHeader().defaultSectionSize()
        assert table.verticalScrollBar().maximum()==0
