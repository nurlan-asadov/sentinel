import os
os.environ.setdefault('QT_QPA_PLATFORM', 'offscreen')
import time
from pathlib import Path
import pytest
from PySide6.QtCore import QTimer
from PySide6.QtWidgets import QApplication
from sentinel.config import Config
from sentinel.collector import Collector
from sentinel.engine import Engine
from sentinel.gui import Window, STYLE
from sentinel.windows import inspect_file


def test_native_collector_smoke():
    processes, connections, gaps = Collector().snapshot()
    assert processes and gaps
    assert any(p.pid == os.getpid() and p.started for p in processes)
    assert all(c.protocol in {'TCP', 'UDP'} for c in connections)


def test_engine_publishes_and_stops(tmp_path):
    snapshots = []
    engine = Engine(Config(poll_seconds=1), tmp_path, snapshots.append)
    engine.start()
    try:
        deadline = time.monotonic()+15
        while not snapshots and time.monotonic() < deadline:
            time.sleep(0.05)
        assert snapshots and 'connections' in snapshots[-1], snapshots
        assert {'snapshot_cycles','snapshot_failures','sysmon_events_dropped','metadata_jobs_dropped'} <= snapshots[-1]['health'].keys()
    finally:
        engine.stop(); engine.thread.join(timeout=10)
    assert not engine.thread.is_alive()


def test_manual_refresh_wakes_collector_without_waiting_for_poll(tmp_path):
    snapshots=[]
    engine=Engine(Config(poll_seconds=300),tmp_path,snapshots.append);engine.start()
    try:
        deadline=time.monotonic()+10
        while not snapshots and time.monotonic()<deadline:time.sleep(.02)
        assert snapshots and 'connections' in snapshots[-1]
        initial=len(snapshots);engine.request_refresh();deadline=time.monotonic()+5
        while len(snapshots)==initial and time.monotonic()<deadline:time.sleep(.02)
        assert len(snapshots)>initial
    finally:
        engine.stop();engine.thread.join(timeout=10)
    assert not engine.thread.is_alive()


def test_pause_preserves_last_snapshot_and_resume_collects_again(tmp_path, monkeypatch):
    import sentinel.engine as engine_module
    calls=[]
    class StubCollector:
        def snapshot(self):
            calls.append(time.monotonic())
            return [], [], []
    monkeypatch.setattr(engine_module,'Collector',StubCollector)
    snapshots=[];engine=Engine(Config(poll_seconds=300),tmp_path,snapshots.append);engine.start()
    try:
        deadline=time.monotonic()+3
        while not snapshots and time.monotonic()<deadline:time.sleep(.01)
        assert snapshots and 'connections' in snapshots[-1]
        engine.set_paused(True)
        deadline=time.monotonic()+1
        while not any(s.get('paused') for s in snapshots) and time.monotonic()<deadline:time.sleep(.01)
        assert any(s.get('paused') for s in snapshots)
        paused_calls=len(calls);time.sleep(.65)
        assert len(calls)==paused_calls
        engine.set_paused(False)
        deadline=time.monotonic()+2
        while len(calls)==paused_calls and time.monotonic()<deadline:time.sleep(.01)
        assert len(calls)>paused_calls
    finally:
        engine.stop();engine.thread.join(timeout=5);engine.metadata_thread.join(timeout=5)
    assert not engine.thread.is_alive()


def test_stopped_worker_is_restarted_with_bounded_backoff(tmp_path):
    engine=Engine(Config(),tmp_path,lambda _state:None)
    engine.run=lambda:None
    try:
        assert engine.start()==[]
        engine.thread.join(timeout=2)
        assert not engine.thread.is_alive()
        assert engine.ensure_workers()==['collector']
        engine.thread.join(timeout=2)
        assert engine.worker_restarts['collector']==1
        assert engine.ensure_workers()==[]  # First retry is delayed by one second.
        time.sleep(1.05)
        assert engine.ensure_workers()==['collector']
        engine.thread.join(timeout=2)
        assert engine.worker_restarts['collector']==2
    finally:
        engine.stop()
        for worker in (engine.thread,engine.sysmon_thread,engine.metadata_thread):
            if worker:worker.join(timeout=2)


def test_health_counters_are_cumulative_and_include_queue_capacity(tmp_path):
    engine=Engine(Config(),tmp_path,lambda _state:None)
    engine.metric_add('sysmon_events_dropped',2)
    engine.metric_add('snapshot_failures')
    health=engine.health_snapshot()
    assert health['sysmon_events_dropped']==2
    assert health['snapshot_failures']==1
    assert health['sysmon_queue_depth']==0
    assert health['sysmon_queue_capacity']==2048


def test_process_hash_and_signature_are_applied_by_background_worker(tmp_path,monkeypatch):
    import sentinel.engine as engine_module
    import sentinel.windows as windows_module
    from sentinel.model import Process
    image=tmp_path/'observed.exe';image.write_bytes(b'fixture executable bytes')
    process=Process(423,time.time()-100,'fixture.exe',str(image))
    class StubCollector:
        def snapshot(self):return [process],[],['Synthetic process fixture only']
    monkeypatch.setattr(engine_module,'Collector',StubCollector)
    calls=[]
    def inspect(path,max_size):
        calls.append((path,max_size))
        stat=Path(path).stat()
        return {'path':path,'sha256':'a'*64,'signature':'Valid','signer':'Test Publisher',
                'size':stat.st_size,'created':1.0,'modified':2.0,
                'file_identity':{'device':stat.st_dev,'file_id':stat.st_ino,'size':stat.st_size,'modified_ns':stat.st_mtime_ns},'metadata_status':'complete'}
    monkeypatch.setattr(windows_module,'inspect_file',inspect)
    snapshots=[];engine=Engine(Config(poll_seconds=1),tmp_path/'data',snapshots.append);engine.start()
    try:
        deadline=time.monotonic()+5
        while time.monotonic()<deadline:
            if snapshots and snapshots[-1].get('processes') and snapshots[-1]['processes'][0]['process']['sha256']:
                break
            time.sleep(.02)
        assert snapshots[-1]['processes'][0]['process']['sha256']=='a'*64
        assert snapshots[-1]['processes'][0]['process']['signature']=='Valid'
        assert calls==[(str(image),256*1024**2)]
    finally:
        engine.stop();engine.thread.join(timeout=10);engine.metadata_thread.join(timeout=10)
    assert not engine.thread.is_alive() and not engine.metadata_thread.is_alive()
    restarted=[];engine2=Engine(Config(poll_seconds=1),tmp_path/'data',restarted.append);engine2.start()
    try:
        deadline=time.monotonic()+5
        while time.monotonic()<deadline:
            if restarted and restarted[-1].get('processes') and restarted[-1]['processes'][0]['process']['sha256']:
                break
            time.sleep(.02)
        assert restarted[-1]['processes'][0]['process']['sha256']=='a'*64
        assert len(calls)==1  # Exact path/size/mtime cache survives restart.
    finally:
        engine2.stop();engine2.thread.join(timeout=10);engine2.metadata_thread.join(timeout=10)
    assert not engine2.thread.is_alive() and not engine2.metadata_thread.is_alive()
    image.write_bytes(b'updated fixture executable with a new identity')
    refreshed=[];engine3=Engine(Config(poll_seconds=1),tmp_path/'data',refreshed.append);engine3.start()
    try:
        deadline=time.monotonic()+5
        while time.monotonic()<deadline:
            if len(calls)>1 and refreshed and refreshed[-1].get('processes') and refreshed[-1]['processes'][0]['process']['sha256']:
                break
            time.sleep(.02)
        assert len(calls)==2
    finally:
        engine3.stop();engine3.thread.join(timeout=10);engine3.metadata_thread.join(timeout=10)
    assert not engine3.thread.is_alive() and not engine3.metadata_thread.is_alive()


def test_gui_all_pages_and_background_export(tmp_path):
    app = QApplication.instance() or QApplication([])
    app.setStyleSheet(STYLE)
    window = Window(Config(), tmp_path, start_engine=False)
    assert {action.text() for action in window.tray_icon.contextMenu().actions()} >= {
        'Open Sentinel', 'Monitoring Status: Starting', 'Recent Security Alerts',
        'Refresh now', 'Pause Monitoring', 'Resume Monitoring',
        'Notification Settings', 'Exit Sentinel'}
    assert window.tray_alert_menu.actions()[0].text() == 'No open security alerts'
    window.show()
    window.receive({'time': time.time(), 'processes': [], 'connections': [], 'gaps': ['Synthetic UI check only'], 'dns': []})
    prior_state=window.state
    window.receive({'paused': True, 'time': time.time(), 'monitoring_status': 'paused', 'gaps': ['Collection paused by user.']})
    assert window.state is prior_state
    assert window.stats[3].value.text() == 'Paused'
    for index in range(7):
        window.nav.setCurrentRow(index)
        app.processEvents()
        assert window.stack.currentIndex() == index
    deadline = time.monotonic()+5
    while window.pending and time.monotonic() < deadline:
        app.processEvents(); time.sleep(.02)
    assert window.tables['alerts'].rowCount() == 0
    window.preview_ai()
    deadline = time.monotonic()+5
    while window.pending and time.monotonic() < deadline:
        app.processEvents(); time.sleep(.02)
    assert window.preview_data and window.preview_data['findings'] == []
    window.close(); app.processEvents()
    assert not window.isVisible()


def test_config_tray_defaults_and_old_json_compatibility(tmp_path):
    path=tmp_path/'config.json'
    path.write_text('{"poll_seconds": 3}',encoding='utf-8')
    cfg=Config.load(path)
    assert cfg.minimize_to_tray is True
    assert cfg.close_to_tray is False
    assert cfg.native_notifications is True
    cfg.close_to_tray='yes'
    with pytest.raises(ValueError):cfg.validate()


@pytest.mark.skipif(os.name != 'nt', reason='Windows native Authenticode')
def test_native_file_inspection_read_only():
    path = Path(os.environ['SystemRoot'])/'System32/notepad.exe'
    result = inspect_file(str(path))
    assert len(result['sha256']) == 64
    assert result['signature'] in {'Valid', 'NotSigned', 'NotTrusted', 'UnknownError', 'unavailable'}
    assert result['signature'] != 'unavailable', result

