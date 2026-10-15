import json
import time
import urllib.error
import pytest
from sentinel.config import Config
from sentinel.intel import Reputation
from sentinel.model import Indicator, Process, score
from sentinel.storage import Store


@pytest.fixture
def db(tmp_path):
    store = Store(tmp_path / 'sentinel.db')
    yield store
    store.close()


def test_cache_roundtrip_expiry_corruption(db):
    db.cache_put('test', '8.8.8.8', {'malicious': False}, ttl=-1)
    assert db.cache_get('test', '8.8.8.8')['stale']
    db.db.execute("UPDATE reputation SET payload='invalid json'")
    assert db.cache_get('test', '8.8.8.8') is None


def test_event_kind_index_supports_bounded_metadata_cache_load(db):
    indexes={row[1] for row in db.db.execute("PRAGMA index_list(events)")}
    assert 'event_kind_id' in indexes


def test_alert_dedup_ack_and_suppression(db):
    p = Process(1, 1, 'test.exe')
    result = score([Indicator('test', 'provenance', 20, '', '')])
    now = time.time()
    db.alert(p, result, now); db.alert(p, result, now+1)
    row = db.rows('alerts')[0]
    db.set_status(row['id'], 'acknowledged'); db.alert(p, result, now+2)
    assert db.rows('alerts')[0]['status'] == 'acknowledged'
    assert len(db.rows('alerts')) == 1
    db.suppress(p.key)
    db.db.execute('DELETE FROM alerts')
    db.alert(p, result, now+3)
    assert not db.rows('alerts')


def test_alert_notifications_are_created_once_and_only_on_severity_escalation(db):
    p = Process(42, 1, 'review.exe')
    low = score([Indicator('provenance', 'provenance', 20, 'Initial evidence', 'local')])
    high = score([Indicator('provenance', 'provenance', 20, 'Initial evidence', 'local'),
                  Indicator('ancestry', 'ancestry', 25, 'Additional evidence', 'local')])
    first = db.alert(p, low, 10)
    assert first and first['created'] and first['level'] == 'Low'
    assert db.alert(p, low, 11) is None
    escalated = db.alert(p, high, 12)
    assert escalated and escalated['escalated'] and escalated['level'] == 'Medium'
    assert db.alert(p, high, 13) is None
    assert [row['kind'] for row in db.rows('events')] == ['alert_escalated', 'alert_created']


def test_offline_and_private_never_send(db, tmp_path):
    def fail(*args):
        pytest.fail('Network must not be called')
    cfg = Config(external_enabled=True, vt_enabled=True)
    intel = Reputation(db, cfg, tmp_path, fetch=fail, secret=fail)
    assert len(intel.lookup('192.168.1.1')) == 1
    cfg.external_enabled = False
    assert len(intel.lookup('8.8.8.8')) == 1


def test_local_allowlist_precedes_blocklist(db, tmp_path):
    (tmp_path/'blocklist.txt').write_text('8.8.8.0/24\ninvalid\n')
    (tmp_path/'allowlist.txt').write_text('8.8.8.8 # approved\n')
    intel = Reputation(db, Config(), tmp_path)
    assert not intel.local('8.8.8.8')['malicious']
    assert intel.local('8.8.8.9')['malicious']


def test_vt_cache_and_persistent_rate_limit(db, tmp_path):
    calls = []
    def fetch(url, headers):
        calls.append(url)
        return {'data': {'attributes': {'last_analysis_stats': {'malicious': 4}}}}
    cfg = Config(external_enabled=True, vt_enabled=True)
    intel = Reputation(db, cfg, tmp_path, fetch=fetch, secret=lambda _: 'key')
    assert intel.lookup('8.8.8.8')[-1]['malicious']
    assert intel.lookup('8.8.8.8')[-1]['malicious']
    other = Reputation(db, cfg, tmp_path, fetch=fetch, secret=lambda _: 'key')
    assert 'error' in other.lookup('1.1.1.1')[-1]
    assert len(calls) == 1


def test_rate_limit_error_and_missing_key(db, tmp_path):
    def fetch(*args):
        raise urllib.error.HTTPError('https://example.test', 429, 'rate limited', {}, None)
    cfg = Config(external_enabled=True, vt_enabled=True)
    intel = Reputation(db, cfg, tmp_path, fetch=fetch, secret=lambda _: 'key')
    assert intel.lookup('8.8.8.8')[-1]['stale']
    assert float(db.db.execute("SELECT value FROM meta WHERE key='rate:virustotal'").fetchone()[0]) > time.time()+3500


def test_retention_bounds(db):
    for i in range(20):
        db.event('test', {'i': i})
    db.event('old', {}, stamp=1)
    db.prune(1, 10)
    assert len(db.rows('events')) == 10


def test_corrupt_db_preserved(tmp_path):
    path = tmp_path/'bad.db'; path.write_bytes(b'not a database')
    with pytest.raises(RuntimeError):
        Store(path)
    assert path.read_bytes() == b'not a database'

