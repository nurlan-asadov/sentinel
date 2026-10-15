"""Behavioral UI regression checks use explicitly synthetic local evidence."""
import os
os.environ.setdefault('QT_QPA_PLATFORM','offscreen')
import json
import time
from dataclasses import asdict
from pathlib import Path
import pytest
from PySide6.QtCore import Qt, QItemSelectionModel, QEvent
from PySide6.QtWidgets import QApplication
from sentinel.config import Config
from sentinel.detection import Detector
from sentinel.gui import Window,configure_app
from sentinel.model import Process,Connection,Indicator,score
from sentinel.storage import Store
from sentinel.ui_components import stable_record


def settle(window,app):
    deadline=time.monotonic()+8
    while time.monotonic()<deadline:
        app.processEvents()
        if not window.pending:
            app.processEvents()
            if not window.pending and not window.history_busy:return
        time.sleep(.01)
    pytest.fail('Background UI task did not complete')


@pytest.fixture
def ui(tmp_path):
    app=QApplication.instance() or QApplication([]);configure_app(app)
    now=time.time()
    p=Process(111,now-1000,'fixture-agent.exe',r'C:\Synthetic\Temp\fixture-agent.exe',signature='NotSigned')
    other=Process(222,now-1000,'fixture-service.exe',r'C:\Windows\fixture-service.exe',signature='Valid')
    detector=Detector(Config())
    for i in range(8):detector.observe(Connection(now-420+i*60,p,'192.0.2.10',40000+i,'203.0.113.25',443,direction='outbound'))
    risk=detector.analyze(p,now,[]);clean=detector.analyze(other,now,[])
    entries=[Connection(now,p,'192.0.2.10',40001,'203.0.113.25',443,state='ESTABLISHED'),
        Connection(now,p,'192.0.2.10',40002,'198.51.100.7',443,state='ESTABLISHED'),
        Connection(now,other,'0.0.0.0',5353,protocol='UDP',state='NONE'),
        Connection(now,other,'0.0.0.0',8080,state='LISTEN')]
    state={'time':now,'processes':[{'process':asdict(p),'process_key':p.key,**risk},{'process':asdict(other),'process_key':other.key,**clean}],
        'connections':[{**asdict(c),'first_observed':now-12,'observed_duration_s':12} for c in entries],
        'gaps':['Synthetic UI regression fixture; not production data'],'dns':[]}
    db=Store(tmp_path/'sentinel.db')
    db.alert(p,risk,now-1);db.alert(other,score([Indicator('synthetic_low','cadence',20,'Fixture only','test')]),now-1)
    db.event('flow_first_observed',asdict(entries[0]),p.key,now-1)
    db.event('sysmon_22',{'fields':{'ProcessId':'111','QueryName':'example.test','QueryResults':'203.0.113.25'},'source':'sysmon'},p.key,now-1)
    db.db.commit();db.close()
    w=Window(Config(),tmp_path,start_engine=False);w.show();w.receive(state);settle(w,app)
    yield w,app,state
    settle(w,app);w.close();app.processEvents();w.deleteLater();app.sendPostedEvents(None,QEvent.DeferredDelete)


def visible(table):return sum(not table.isRowHidden(i) for i in range(table.rowCount()))


def find(table,predicate):
    return next(i for i in range(table.rowCount()) if predicate(table.item(i,0).data(Qt.UserRole)))


def test_navigation_collapse_and_small_window(ui):
    w,app,_=ui
    for width,height in [(1024,768),(1280,800),(1920,1080)]:
        w.resize(width,height);app.processEvents()
        assert w.width()==width and w.height()==height
        for index in range(7):
            w.nav.setCurrentRow(index);app.processEvents()
            assert w.stack.currentIndex()==index
    w.nav.toggle();assert w.nav.width()==64
    w.nav.setCurrentRow(1);assert w.stack.currentIndex()==1
    w.nav.toggle();assert w.nav.width()==212


def test_socket_search_protocol_scope_and_empty_states(ui):
    w,app,_=ui;w.nav.setCurrentRow(1);table=w.tables['connections']
    assert visible(table)==4
    w.protocol.setCurrentText('UDP');assert visible(table)==1
    w.protocol.setCurrentIndex(0);w.connection_scope.setCurrentText('Listeners');assert visible(table)==1
    w.connection_scope.setCurrentText('With risk indicators');assert visible(table)==2
    table.search.setText('198.51.100.7');assert visible(table)==1
    table.search.setText('nonexistent');assert visible(table)==0
    assert table.empty_title.text()=='No matching records'
    table.search.clear();assert visible(table)==2


def test_connection_identity_and_selection_survive_updates(ui):
    w,app,state=ui;w.nav.setCurrentRow(1);table=w.tables['connections']
    index=find(table,lambda r:r.get('local_port')==40002);table.selectRow(index)
    expected=stable_record(table.current_record());assert table.current_record()['remote_ip']=='198.51.100.7'
    assert '198.51.100.7' in w.inspector.raw.toPlainText()
    w.inspector.hide();w.receive({**state,'connections':list(reversed(state['connections']))});app.processEvents()
    assert stable_record(table.current_record())==expected
    assert not w.inspector.isVisible()
    table.cellClicked.emit(table.currentRow(),0);app.processEvents();assert w.inspector.isVisible()
    w.resize(1024,768);app.processEvents();assert w.splitter.orientation()==Qt.Vertical
    assert w.height()==768 and not w.content.isVisible()
    assert w.inspector.height()>500
    w.inspector.close_button.click();app.processEvents();assert w.content.isVisible()


def test_copy_related_navigation_and_action_state(ui):
    w,app,_=ui;w.nav.setCurrentRow(1);table=w.tables['connections']
    index=find(table,lambda r:r.get('local_port')==40001);table.selectRow(index)
    w.copy_record(table);assert json.loads(QApplication.clipboard().text())['remote_ip']=='203.0.113.25'
    w.related('processes');assert w.nav.currentRow()==4 and w.analysis_tabs.currentIndex()==1
    assert w.tables['processes'].current_record()['process']['pid']==111
    w.tables['processes'].search.setText('not-present')
    assert not any(b.isEnabled() for key,b in w.action_buttons if key=='processes')


def test_alert_filters_multiselection_status_and_scope(ui):
    w,app,_=ui;w.navigate('alerts');settle(w,app);table=w.tables['alerts']
    assert table.rowCount()==2
    w.severity.setCurrentText('Medium');assert visible(table)==1
    w.severity.setCurrentText('All')
    table.clearSelection()
    for i in range(table.rowCount()):
        table.selectionModel().select(table.model().index(i,0),QItemSelectionModel.Select|QItemSelectionModel.Rows)
    selected_before={table.item(i.row(),0).data(Qt.UserRole)['id'] for i in table.selectionModel().selectedRows()}
    w.apply_history(w.history)
    selected_after={table.item(i.row(),0).data(Qt.UserRole)['id'] for i in table.selectionModel().selectedRows()}
    assert selected_before==selected_after and len(selected_after)==2
    w.only_selected.setChecked(True);assert set(w.report_args()[2])==selected_after
    index=find(table,lambda r:r['level']=='Medium');table.selectRow(index)
    identifier=table.current_record()['id'];w.status_selected('acknowledged');settle(w,app)
    assert next(a for a in w.db.rows('alerts') if a['id']==identifier)['status']=='acknowledged'
    w.alert_status.setCurrentText('acknowledged');assert visible(table)==1


def test_timeline_type_and_dns_evidence(ui):
    w,app,_=ui
    assert w.tables['dns'].rowCount()==1
    w.navigate('timeline');settle(w,app);w.event_type.setCurrentText('sysmon_22')
    assert visible(w.tables['timeline'])==1
    table=w.tables['timeline'];index=find(table,lambda r:r['kind']=='sysmon_22');table.selectRow(index)
    assert 'example.test' in w.inspector.raw.toPlainText()


def test_settings_form_json_roundtrip_and_invalid_save(ui):
    w,app,_=ui;w.navigate('settings')
    assert set(w.setting_controls)==set(asdict(Config()))
    w.setting_controls['poll_seconds'].setValue(7);w.setting_controls['sysmon_enabled'].setChecked(True)
    w.save_settings();saved=Config.load(w.directory/'config.json')
    assert saved.poll_seconds==7 and saved.sysmon_enabled
    assert w.config.poll_seconds==3 and not w.config.sysmon_enabled  # restart behavior preserved
    w.settings_tabs.setCurrentIndex(2);data=json.loads(w.config_text.toPlainText());data['poll_seconds']=9
    w.config_text.setPlainText(json.dumps(data));w.settings_tabs.setCurrentIndex(0)
    assert w.setting_controls['poll_seconds'].value()==9
    w.settings_tabs.setCurrentIndex(2);w.config_text.setPlainText('{invalid');w.save_settings()
    assert Config.load(w.directory/'config.json').poll_seconds==7
    assert w.notification.property('level')=='error'


@pytest.mark.parametrize('name,extension,description',[('JSON','json','JSON (*.json)'),('CSV','csv','CSV (*.csv)'),('HTML','html','HTML (*.html)'),('Markdown','md','Markdown (*.md)')])
def test_each_export_control_reaches_real_writer(ui,monkeypatch,tmp_path,name,extension,description):
    w,app,_=ui;w.navigate('reports');w.export_format.setCurrentText(name)
    path=tmp_path/f'export.{extension}'
    monkeypatch.setattr('sentinel.ui_actions.QFileDialog.getSaveFileName',lambda *args,**kwargs:(str(path),description))
    w.export_report();settle(w,app)
    assert path.exists() and path.stat().st_size>100
    assert 'Export complete' in w.export_status.text()


def test_async_inspection_stores_and_displays_result(ui,monkeypatch):
    w,app,_=ui;w.navigate('processes');table=w.tables['processes'];table.selectRow(find(table,lambda r:r['process']['pid']==111))
    monkeypatch.setattr('sentinel.ui_actions.inspect_file',lambda path:{'path':path,'sha256':'a'*64,'signature':'NotSigned','signer':''})
    w.inspect_selected(table);settle(w,app)
    assert 'a'*64 in w.inspector.result.toPlainText()
    assert any(e['kind']=='file_investigation' for e in w.db.rows('events'))
    assert not w.engine.enrichments.empty()


def test_export_failure_is_visible_in_reports(ui,monkeypatch,tmp_path):
    w,app,_=ui
    monkeypatch.setattr('sentinel.ui_actions.QFileDialog.getSaveFileName',lambda *a,**k:(str(tmp_path/'fail.json'),'JSON (*.json)'))
    def denied(*args):raise PermissionError('Synthetic export denied')
    monkeypatch.setattr('sentinel.ui_actions.export',denied)
    w.export_report();settle(w,app)
    assert 'Export failed' in w.export_status.text()
    assert w.notification.property('level')=='error'


def test_ui_remains_responsive_and_results_keep_original_process(ui,monkeypatch):
    import threading
    from PySide6.QtCore import QTimer
    w,app,_=ui;w.navigate('processes');table=w.tables['processes']
    release=threading.Event();started=threading.Event()
    def inspect(path):
        started.set();release.wait(2)
        return {'path':path,'sha256':'b'*64,'signature':'NotSigned'}
    monkeypatch.setattr('sentinel.ui_actions.inspect_file',inspect)
    table.selectRow(find(table,lambda r:r['process']['pid']==111));w.inspect_selected(table)
    ticks=[];timer=QTimer();timer.setInterval(10);timer.timeout.connect(lambda:ticks.append(1));timer.start()
    table.selectRow(find(table,lambda r:r['process']['pid']==222))
    deadline=time.monotonic()+.25
    while time.monotonic()<deadline:app.processEvents();time.sleep(.005)
    assert len(ticks)>=3 and started.is_set()
    release.set();settle(w,app);timer.stop()
    assert w.inspector.record['process']['pid']==111
    assert 'fixture-agent.exe' in w.inspector.result.toPlainText()
