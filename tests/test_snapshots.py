import csv
import json
import time
from dataclasses import asdict
import pytest
from sentinel.model import Process,Connection
from sentinel.snapshots import (network_snapshot,dns_snapshot,export_snapshot,read_dns,
    dns_record,dns_associations,connection_record,connection_matches,enrich_dns)
from sentinel.storage import Store


def state(count=3):
    p=Process(1234,1700000000,'synthetic.exe',r'C:\Synthetic\app.exe')
    return {'time':1700000010,'processes':[],'connections':[
        {**asdict(Connection(1700000010,p,'192.0.2.10',40000+i,'2001:db8::2' if i==0 else '203.0.113.8',443,'TCP','ESTABLISHED')),
         'first_observed':1700000001,'observed_duration_s':9} for i in range(count)],'gaps':['Synthetic fixture only']}


def test_all_export_ignores_filters_and_has_no_row_page_limit():
    data=network_snapshot(state(2505),{'protocol':'UDP','search':'no match'},filtered=False)
    assert data['record_count']==2505 and len(data['connections'])==2505
    assert data['scope']=='all_collected_connections' and data['filters']=={}
    assert data['collection_timestamp'].startswith('2023-') and data['export_timestamp']
    assert data['is_snapshot'] and any('not complete network history' in s for s in data['limitations'])


def test_explicit_filter_export_and_technical_types(tmp_path):
    source=state(4)
    filters={'protocol':'TCP','status':'ESTABLISHED','scope':'Remote endpoints','search':'2001:db8::2'}
    data=network_snapshot(source,filters,filtered=True)
    assert data['record_count']==1
    row=data['connections'][0]
    assert row['remote_ip']=='2001:db8::2' and row['local_port']==40000
    assert isinstance(row['pid'],int) and isinstance(row['remote_port'],int)
    assert row['remote_hostnames']==[] and row['hostname_basis'] is None
    path=tmp_path/'all.json';export_snapshot(data,path)
    restored=json.loads(path.read_text())
    assert restored['connections'][0]['remote_ip']=='2001:db8::2'
    assert restored['connections'][0]['pid']==1234


def test_csv_headers_counts_unicode_and_formula_safety(tmp_path):
    source=state(2);source['connections'][0]['process']['name']='=UNTRUSTED()'
    data=network_snapshot(source);path=tmp_path/'snapshot.csv';export_snapshot(data,path)
    rows=list(csv.DictReader(path.open(encoding='utf-8-sig',newline='')))
    assert len(rows)==2
    assert rows[0]['process_name']=="'=UNTRUSTED()"
    assert rows[0]['remote_ip']=='2001:db8::2' and rows[0]['local_port']=='40000'
    assert rows[0]['collection_timestamp']==data['collection_timestamp']
    assert rows[0]['export_timestamp']==data['export_timestamp']
    assert rows[0]['record_type']=='connection'


def test_empty_snapshot_keeps_metadata_without_fake_connection(tmp_path):
    data=network_snapshot(state(0));path=tmp_path/'empty.csv';export_snapshot(data,path)
    rows=list(csv.DictReader(path.open(encoding='utf-8-sig',newline='')))
    assert data['record_count']==0 and data['connections']==[]
    assert len(rows)==1 and rows[0]['record_type']=='empty_snapshot_metadata'
    assert rows[0]['pid']=='' and rows[0]['collection_timestamp']


def test_udp_missing_remote_is_preserved():
    source=state(1);c=source['connections'][0];c.update(protocol='UDP',remote_ip='',remote_port=0,state='NONE')
    row=network_snapshot(source)['connections'][0]
    assert row['remote_ip']=='' and row['remote_port']==0 and row['protocol']=='UDP'
    assert not connection_matches(row,{'scope':'Remote endpoints'})
    assert connection_matches(row,{'protocol':'UDP','status':'NONE'})


def test_dns_does_not_guess_query_type_or_verdict():
    event={'id':1,'time':time.time(),'process_key':'1234:1700000000',
        'payload':{'fields':{'ProcessId':'1234','QueryName':'unknown.example.test','QueryResults':'203.0.113.8;2001:db8::2;','QueryStatus':'0'}}}
    record=dns_record(event)
    assert record['query_type'] is None and record['security_indicator'] is None
    assert record['process_name'] is None and record['query_status']=='0'
    assert record['pid']==1234 and 'unknown.example.test'==record['domain']


def test_hostname_association_requires_matching_process_identity():
    source=state(1);connection=source['connections'][0]
    event={'id':1,'time':1700000005,'process_key':'1234:1700000000',
        'payload':{'fields':{'QueryName':'example.test','QueryResults':'2001:db8::2;'}}}
    association=dns_associations([dns_record(event)])
    assert connection_record(connection,associations=association)['remote_hostnames']==['example.test']
    connection['process']['started']=1700000001
    assert connection_record(connection,associations=association)['remote_hostnames']==[]


def test_hostname_association_is_limited_to_recent_same_process_observation():
    connection=state(1)['connections'][0]
    old=dns_record({'id':3,'time':1700000000-301,'process_key':'1234:1700000000',
        'payload':{'fields':{'QueryName':'stale.test','QueryResults':'2001:db8::2'}}})
    assert connection_record(connection,associations=dns_associations([old]))['remote_hostnames']==[]


def test_connection_and_process_risk_are_separate():
    c=state(1)['connections'][0]
    c['connection_risk']={'score':40,'level':'Medium','confidence':'low','indicators':[{'code':'flagged_destination'}]}
    row=connection_record(c,{'score':20,'level':'Low','confidence':'moderate'})
    assert row['process_risk_score']==20 and row['connection_risk_score']==40
    assert row['detection_status']=='Medium' and row['connection_confidence']=='low'


def test_dns_export_reads_beyond_view_limit_and_freezes_id_cutoff(tmp_path):
    db=Store(tmp_path/'dns.db');now=time.time()
    try:
        for i in range(2050):db.event('sysmon_22',{'fields':{'QueryName':f'host{i}.test','ProcessId':'9','QueryResults':'203.0.113.8'}},'9:1',now-1)
        cutoff=db.db.execute('SELECT MAX(id) FROM events').fetchone()[0]
        db.event('sysmon_22',{'fields':{'QueryName':'late-arrival.test'}},stamp=now-1)
        db.event('sysmon_22',{'fields':{'QueryName':'too-old.test'}},stamp=now-4000)
        db.db.commit()
        assert len(read_dns(db,now-3600,now,cutoff,limit=2000))==2000
        records=read_dns(db,now-3600,now,cutoff)
        assert len(records)==2050
        assert all(r['domain'] not in {'late-arrival.test','too-old.test'} for r in records)
        assert len(read_dns(db,now-3600,now,cutoff,domain='HOST2049.TEST'))==1
        data=dns_snapshot(records,now-3600,now,now,cutoff)
        path=tmp_path/'dns.json';export_snapshot(data,path)
        assert json.loads(path.read_text())['record_count']==2050
    finally:db.close()


def test_dns_existing_indicator_is_associated_without_new_detection():
    record=dns_record({'id':1,'time':time.time(),'process_key':'1234:1','payload':{'fields':{'QueryName':'example.test'}}})
    risks={'1234:1':{'process':{'name':'observed.exe'},'indicators':[{'code':'repeated_dns','source':'sysmon_22','kind':'inferred','evidence':{'domain':'example.test'}}]}}
    enriched=enrich_dns([record],risks)[0]
    assert enriched['process_name']=='observed.exe' and enriched['security_indicator'][0]['code']=='repeated_dns'
    record['domain']='different.test'
    assert enrich_dns([record],risks)[0]['security_indicator'] is None


def test_snapshot_export_failure_is_not_swallowed(tmp_path):
    with pytest.raises(ValueError):export_snapshot(network_snapshot(state()),tmp_path/'wrong.html')
    with pytest.raises(OSError):export_snapshot(network_snapshot(state()),tmp_path/'missing'/'out.csv')
