import json
from pathlib import Path
from sentinel.config import Config
from sentinel.detection import Detector
from sentinel.model import Connection, Indicator, Process, fingerprint, identity, score

DATA = json.loads((Path(__file__).parent / 'datasets/flows.json').read_text())


def run_case(name, **kwargs):
    p = Process(123, 1, 'test.exe', r'C:\Windows\test.exe', **kwargs)
    d = Detector(Config())
    for offset in DATA[name]:
        d.observe(Connection(1000+offset, p, '192.168.1.2', offset+1024, '203.0.113.7', 443,
                             direction='outbound', direction_source='synthetic_fixture'))
    return d, p, d.analyze(p, 1400, [])


def test_irregular_is_not_beacon():
    _, _, result = run_case('benign_irregular')
    assert not result['indicators']


def test_periodic_is_low_confidence_not_c2():
    for case in ('periodic', 'jittered_periodic'):
        _, _, result = run_case(case)
        assert result['score'] == 20
        assert result['finding'] == 'inconclusive'
        evidence = result['indicators'][0]['evidence']
        assert evidence['observations'] == 7
        assert evidence['interval_cv'] <= 0.15


def test_insufficient_observations():
    assert run_case('insufficient')[2]['score'] == 0


def test_unknown_identity_not_correlated():
    p = Process(9, None)
    d = Detector(Config())
    for i in range(10):
        d.observe(Connection(i*60, p, '', 1234, '203.0.113.7', 443))
    assert not d.callbacks


def test_duplicate_timestamp_not_counted():
    d, p, _ = run_case('periodic')
    c = Connection(1360, p, '', 1234, '203.0.113.7', 443)
    for _ in range(99):
        d.observe(c)
    assert len(next(iter(d.callbacks.values()))) == 7


def test_window_and_pid_reuse():
    d, p, _ = run_case('periodic')
    assert d.analyze(Process(123, 999, 'other'), 1400, [])['score'] == 0
    assert d.analyze(p, 10000, [])['score'] == 0
    assert not d.callbacks and not d.destinations


def test_inbound_excluded():
    p = Process(10, 1)
    d = Detector(Config())
    d.observe(Connection(60, p, '', 443, '203.0.113.1', 5000, direction='inbound'))
    assert not d.callbacks


def test_unknown_direction_is_not_assumed_outbound():
    p=Process(10,1);d=Detector(Config())
    d.observe(Connection(100,p,'192.168.1.2',42000,'203.0.113.7',443,direction='unknown'))
    assert not d.callbacks
    assert d.destinations[p.key]=={'203.0.113.7':100}
    d.exclude_inbound_peer(p.key,'203.0.113.7')
    assert p.key not in d.destinations


def test_correlated_provenance_does_not_stack():
    result = score([Indicator('a', 'provenance', 15, '', ''), Indicator('b', 'provenance', 20, '', '')])
    assert result['score'] == 20
    assert result['level'] == 'Low'


def test_critical_requires_three_groups_with_reputation():
    items = [Indicator(str(i), str(i), 40, '', '') for i in range(3)]
    assert score(items)['level'] == 'High'
    items.append(Indicator('rep', 'reputation', 40, '', ''))
    assert score(items)['level'] == 'Critical'


def test_stale_intelligence_excluded():
    d, p, _ = run_case('periodic')
    rep = {'source': 'test', 'indicator': '203.0.113.7', 'malicious': True, 'stale': True}
    assert d.analyze(p, 1400, [rep])['score'] == 20
    rep['stale'] = False
    assert d.analyze(p, 1400, [rep])['score'] == 60


def test_writable_and_unsigned_not_double_counted():
    d, p, _ = run_case('periodic')
    p.path = r'C:\Users\Test\AppData\Local\Temp\test.exe'
    p.signature = 'NotSigned'
    assert d.analyze(p, 1400, [])['score'] == 40


def test_severity_thresholds_confidence_and_separate_alert_field():
    assert score([Indicator('a','signal',19,'','s1')])['level']=='Informational'
    low=score([Indicator('a','signal',20,'','s1')])
    assert low['level']=='Low' and low['alert_severity']=='Low' and low['confidence']=='low'
    moderate=score([Indicator('a','signal',20,'','s1'),Indicator('b','other',20,'','s2')])
    assert moderate['level']=='Medium' and moderate['confidence']=='moderate'
    high=score([Indicator(str(i),str(i),10,'',f's{i}') for i in range(3)]+
               [Indicator('rep','reputation',40,'','rep-source',{}, 'external')])
    assert high['confidence']=='high' and high['level']=='High'


def test_alert_fingerprint_distinguishes_remote_targets():
    p='1:1'
    a=score([Indicator('flagged_destination','reputation',40,'','vt',{'remote_ip':'203.0.113.1'})])
    b=score([Indicator('flagged_destination','reputation',40,'','vt',{'remote_ip':'203.0.113.2'})])
    assert fingerprint(p,a)!=fingerprint(p,b)


def test_dns_repetition():
    p = Process(1, 1)
    d = Detector(Config())
    for i in range(25):
        d.observe_dns(p.key, 'example.test', 1000+i)
    assert d.analyze(p, 1100, [])['score'] == 10
