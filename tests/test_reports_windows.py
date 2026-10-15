import json
from pathlib import Path
import pytest
from sentinel.config import Config
from sentinel.reports import export, redact_for_ai, ai_analyze, safe_cell, report
from sentinel.storage import Store
from sentinel.windows import parse_sysmon, inspect_file, sysmon_direction, attribute_sysmon_direction, sysmon_connection, is_local_path
from sentinel.model import Process, Connection


XML = '''<Events><Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event"><System><EventID>22</EventID><EventRecordID>4</EventRecordID><TimeCreated SystemTime="2026-10-15T00:00:00Z"/></System><EventData><Data Name="QueryName">example.test</Data><Data Name="ProcessId">123</Data></EventData></Event></Events>'''


def test_sysmon_parse_and_untrusted_xml():
    event = parse_sysmon(XML)[0]
    assert event['event_id'] == 22 and event['fields']['QueryName'] == 'example.test'
    with pytest.raises(ValueError):
        parse_sysmon('<!DOCTYPE foo [<!ENTITY x "test">]><Events/>')


def test_network_and_relative_executable_paths_are_not_opened():
    assert not is_local_path(r'\\server\share\program.exe')
    assert not is_local_path(r'relative\program.exe')
    with pytest.raises(ValueError,match='Network, relative or unsupported'):
        inspect_file(r'\\server\share\program.exe')


def test_direction_is_taken_only_from_explicit_sysmon_initiated_and_exact_live_flow():
    assert sysmon_direction({'Initiated':'true'})=='outbound'
    assert sysmon_direction({'Initiated':'false'})=='inbound'
    assert sysmon_direction({'Initiated':'unknown'})=='unknown'
    p=Process(77,100)
    outbound=Connection(200,p,'192.0.2.4',50000,'198.51.100.8',443,'TCP','ESTABLISHED')
    inbound=Connection(200,p,'192.0.2.4',443,'203.0.113.9',55000,'TCP','ESTABLISHED')
    assert attribute_sysmon_direction([outbound],p.key,{'Initiated':'true','Protocol':'tcp',
        'SourceIp':'192.0.2.4','SourcePort':'50000','DestinationIp':'198.51.100.8','DestinationPort':'443'},200)==1
    assert outbound.direction=='outbound' and outbound.direction_source=='sysmon_event3'
    assert attribute_sysmon_direction([inbound],p.key,{'Initiated':'false','Protocol':'tcp',
        'SourceIp':'203.0.113.9','SourcePort':'55000','DestinationIp':'192.0.2.4','DestinationPort':'443'},200)==1
    assert inbound.direction=='inbound'
    assert attribute_sysmon_direction([outbound],p.key,{'Initiated':'true','Protocol':'tcp',
        'SourceIp':'192.0.2.4','SourcePort':'50000','DestinationIp':'198.51.100.8','DestinationPort':'443'},900)==0
    assert attribute_sysmon_direction([outbound],p.key,{'Initiated':'missing'},200)==0
    built=sysmon_connection({'Initiated':'true','Protocol':'tcp','SourceIp':'192.0.2.4','SourcePort':'50000',
        'DestinationIp':'198.51.100.8','DestinationPort':'443'},p,200)
    assert built and built.direction=='outbound' and built.direction_source=='sysmon_event3'
    assert sysmon_connection({'Initiated':'false','Protocol':'tcp'},p,200) is None
    assert sysmon_connection({'Initiated':'true','Protocol':'tcp','SourceIp':'garbage','SourcePort':'bad',
        'DestinationIp':'198.51.100.8','DestinationPort':'443'},p,200) is None
    ipv6=Connection(200,p,'2001:db8::1',50001,'2001:db8::2',443,'TCP','ESTABLISHED')
    assert attribute_sysmon_direction([ipv6],p.key,{'Initiated':'true','Protocol':'tcp',
        'SourceIp':'2001:0db8:0000:0000:0000:0000:0000:0001','SourcePort':'50001',
        'DestinationIp':'2001:0db8:0000:0000:0000:0000:0000:0002','DestinationPort':'443'},200)==1


def test_reports_escape_html_csv_and_markdown(tmp_path):
    data = {'generated_at': 'now', 'synthetic': True, 'alerts': [],
            'events': [{'time': 1, 'process_key': '=FORMULA()', 'payload': '<script>alert(1)</script>```'}],
            'reputation': [], 'audit': []}
    for extension in ('json', 'csv', 'html', 'md'):
        path = tmp_path/f'report.{extension}'
        export(data, path)
        assert path.stat().st_size > 0
    assert '<script>' not in (tmp_path/'report.html').read_text()
    assert "'=FORMULA()" in (tmp_path/'report.csv').read_text(encoding='utf-8-sig')
    assert (tmp_path/'report.md').read_text().count('```') == 2
    assert json.loads((tmp_path/'report.json').read_text()) == data


def test_ai_redaction_and_default_disabled():
    data = {'alerts': [{'payload': {'score': 20, 'level': 'Low', 'path': 'secret', 'ip': '8.8.8.8', 'indicators': [{'code': 'cadence', 'evidence': 'private'}]}}]}
    preview = redact_for_ai(data)
    assert 'secret' not in json.dumps(preview) and '8.8.8.8' not in json.dumps(preview)
    with pytest.raises(ValueError):
        ai_analyze(Config(), preview, 'key', lambda *a: pytest.fail('Must not send'))


def test_selected_time_range_report(tmp_path):
    db = Store(tmp_path/'test.db')
    try:
        db.event('a', {}, 'one', stamp=10); db.event('b', {}, 'two', stamp=20)
        assert len(report(db, 0, 15)['events']) == 1
        assert report(db, 0, 30, selected=[])['events'] == []
    finally:
        db.close()


@pytest.mark.parametrize('kwargs', [{'poll_seconds': 0}, {'retention_days': -1}, {'max_rows': 1}, {'poll_seconds': 1.5}, {'external_enabled': 'yes'}])
def test_invalid_config(kwargs):
    with pytest.raises(ValueError):
        Config(**kwargs).validate()


def test_config_roundtrip(tmp_path):
    path = tmp_path/'config.json'
    cfg = Config(); cfg.save(path)
    assert Config.load(path) == cfg
