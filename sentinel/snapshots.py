"""Typed snapshot adapters and CSV/JSON export; no collection or detection rules."""
from __future__ import annotations
import csv
import ipaddress
import json
import os
import re
import tempfile
from datetime import datetime, timezone
from pathlib import Path, PureWindowsPath
from .model import utc
from .reports import safe_cell

NETWORK_LIMITS=[
    'This is the collector snapshot captured when export was requested, not complete network history.',
    'Polling can miss short-lived connections; UDP often lacks a remote endpoint and direction is usually unknown.',
    'A hostname associated through observed DNS is not verified remote-server identity. No reverse DNS queries are made.',
    'Detection fields describe existing process risk, not a confirmed verdict on every connection.']
DNS_LIMITS=[
    'Only retained Sysmon event 22 observations are included; Sysmon must already be installed, configured and readable.',
    'Encrypted/application-specific DNS, missing source events, log loss and attribution limits can reduce visibility.',
    'The current source does not provide a reliable query type; missing type/status/identity remains null.',
    'No domain is classified malicious simply because its name is unfamiliar.']


def iso(stamp):
    return datetime.fromtimestamp(float(stamp),timezone.utc).isoformat() if stamp is not None else None


def dns_record(event):
    payload=event.get('payload',{})
    fields=payload.get('fields',{})
    pid=fields.get('ProcessId')
    try:pid=int(pid) if pid is not None and str(pid).strip() else None
    except (ValueError,TypeError):pid=None
    image=fields.get('Image') or ''
    return {'event_id':event.get('id'),'timestamp':iso(event.get('time')),
        'timestamp_epoch':event.get('time'),'process_key':event.get('process_key',''),
        'process_name':PureWindowsPath(image).name or None,'pid':pid,'image':image or None,
        'domain':fields.get('QueryName') or '', 'query_type':fields.get('QueryType') or None,
        'response':fields.get('QueryResults') or None,'query_status':fields.get('QueryStatus') or None,
        'security_indicator':None,'source':'Sysmon Event 22','raw_event':event}


def read_dns(store,start=0,end=None,max_event_id=None,limit=None,domain=''):
    where=['kind=?','time>=?','time<=?'];args=['sysmon_22',start,end if end is not None else datetime.now().timestamp()]
    if max_event_id is not None:where.append('id<=?');args.append(max_event_id)
    query='SELECT id,time,kind,process_key,payload FROM events WHERE '+' AND '.join(where)+' ORDER BY time DESC,id DESC'
    result=[]
    for row in store.db.execute(query,args):
        record=dict(row)
        try:record['payload']=json.loads(record['payload'])
        except (ValueError,TypeError):continue
        if not isinstance(record['payload'],dict) or not isinstance(record['payload'].get('fields'),dict):continue
        record=dns_record(record)
        if domain.casefold() not in record['domain'].casefold():continue
        result.append(record)
        if limit is not None and len(result)>=limit:break
    return result


def _canonical_ip(text):
    try:
        addr=ipaddress.ip_address(str(text or '').strip('[], '))
        return str(getattr(addr,'ipv4_mapped',None) or addr)
    except ValueError:return None


def enrich_dns(records,risks):
    """Associate existing process identity/rule evidence; never infer a query type or malicious verdict."""
    result=[]
    for original in records:
        record=dict(original);risk=risks.get(record['process_key'],{});p=risk.get('process',{})
        if not record['process_name'] and p:
            record['process_name']=p.get('name');record['process_name_basis']='Matched observed process lifetime identity'
        indicators=[i for i in risk.get('indicators',[]) if i.get('code')=='repeated_dns'
            and i.get('evidence',{}).get('domain','').casefold().rstrip('.')==record['domain'].casefold().rstrip('.')]
        record['security_indicator']=indicators or None
        result.append(record)
    return result


def dns_associations(records):
    result={}
    for row in records:
        if not row.get('domain') or not row.get('process_key'):continue
        for token in re.split(r'[;\s]+',row.get('response') or ''):
            ip=_canonical_ip(token)
            if ip:result.setdefault((row['process_key'],ip),[]).append({
                'domain':row['domain'],'timestamp_epoch':row.get('timestamp_epoch'),
                'event_id':row.get('event_id'),'source':row.get('source')})
    return result


def connection_record(connection,risk=None,associations=None):
    p=connection['process'];pk=f"{p.get('pid')}:{p.get('started')}";risk=risk or {}
    connection_risk=connection.get('connection_risk') or {}
    collected=connection.get('time')
    dns_matches=[]
    for row in (associations or {}).get((pk,_canonical_ip(connection.get('remote_ip',''))),[]):
        stamp=row.get('timestamp_epoch')
        if collected is None or stamp is None or abs(float(collected)-float(stamp)) <= 300:
            dns_matches.append(row)
    hostnames=sorted({row['domain'] for row in dns_matches})
    return {'process_name':p.get('name'),'pid':p.get('pid'),'process_start_time':p.get('started'),
        'process_key':pk,'executable_path':p.get('path'),'parent_pid':p.get('ppid'),'parent_process':p.get('parent'),
        'parent_executable_path':p.get('parent_path'),'signature':p.get('signature'),'signer':p.get('signer'),'sha256':p.get('sha256'),
        'executable_size':p.get('file_size'),'executable_created':iso(p.get('file_created')),'executable_modified':iso(p.get('file_modified')),
        'process_metadata_status':p.get('metadata_status'),
        'protocol':connection.get('protocol'),'local_ip':connection.get('local_ip'),'local_port':connection.get('local_port'),
        'remote_ip':connection.get('remote_ip'),'remote_port':connection.get('remote_port'),
        'state':connection.get('state'),'direction':connection.get('direction','unknown'),
        'direction_source':connection.get('direction_source','unavailable'),
        'remote_hostnames':hostnames,'hostname_basis':'Same-process Sysmon DNS response IP within five minutes; association is not proof of hostname' if hostnames else None,
        'dns_correlation_confidence':'limited' if hostnames else None,'dns_correlation_events':dns_matches,
        'first_observed':iso(connection.get('first_observed',connection.get('time'))),
        'observed_at':iso(connection.get('time')),'observed_duration_s':connection.get('observed_duration_s'),
        'source':connection.get('source','psutil_poll'),'process_risk_score':risk.get('score'),
        'process_risk_level':risk.get('level'),'process_confidence':risk.get('confidence'),
        'connection_risk_score':connection_risk.get('score'),'connection_risk_level':connection_risk.get('level'),
        'connection_confidence':connection_risk.get('confidence'),
        'detection_status':connection_risk.get('level') if connection_risk.get('score',0)>0 else 'No destination indicator' if connection_risk else 'Unavailable',
        'connection_indicators':connection_risk.get('indicators',[]),
        'indicators':risk.get('indicators',[]),'collection_gaps':p.get('gaps',[])}


def endpoint(ip,port):
    if not ip:return 'Unavailable'
    return f'[{ip}]:{port}' if ':' in ip else f'{ip}:{port}'


def connection_cells(record):
    return [record['process_name'] or 'Unavailable',record['pid'] if record['pid'] is not None else '',
        record['protocol'],endpoint(record['local_ip'],record['local_port']),endpoint(record['remote_ip'],record['remote_port']),
        record['state'] or 'Unavailable','; '.join(record['remote_hostnames']) or 'Unavailable',record['detection_status']]


def connection_matches(record,filters):
    protocol=filters.get('protocol','All protocols');state=filters.get('status','All statuses');scope=filters.get('scope','All sockets')
    if protocol!='All protocols' and record['protocol']!=protocol:return False
    if state!='All statuses' and (record['state'] or 'Unavailable')!=state:return False
    if scope=='Remote endpoints' and not record['remote_ip']:return False
    if scope=='Listeners' and record['state']!='LISTEN':return False
    if scope=='With risk indicators' and not ((record['process_risk_score'] or 0)>0 or (record.get('connection_risk_score') or 0)>0):return False
    text=filters.get('search','').strip().casefold()
    return not text or text in ' '.join(str(v) for v in connection_cells(record)).casefold()


def network_snapshot(state,filters=None,dns_records=None,filtered=False):
    risk={p['process_key']:p for p in state.get('processes',[])}
    association=dns_associations(dns_records or [])
    records=[]
    for c in state.get('connections',[]):
        p=c['process'];record=connection_record(c,risk.get(f"{p.get('pid')}:{p.get('started')}"),association)
        if not filtered or connection_matches(record,filters or {}):records.append(record)
    return {'schema':'sentinel.connections.v1','is_snapshot':True,
        'collection_timestamp':iso(state.get('time')),'export_timestamp':utc(),
        'scope':'filtered_results' if filtered else 'all_collected_connections',
        'filters':filters or {} if filtered else {},'record_count':len(records),
        'limitations':NETWORK_LIMITS+state.get('gaps',[]),'connections':records}


def dns_snapshot(records,start,end,collected_at,max_event_id,domain=''):
    return {'schema':'sentinel.dns.v1','is_snapshot':False,'collection_timestamp':iso(collected_at),
        'export_timestamp':utc(),'scope':'filtered_domain_in_time_range' if domain else 'all_retained_dns_in_time_range',
        'range':{'start':iso(start),'end':iso(end),'max_event_id':max_event_id},
        'filters':{'domain':domain},'record_count':len(records),'limitations':DNS_LIMITS,'dns_observations':records}


def _write_snapshot(data,path):
    path=Path(path)
    if path.suffix.casefold()=='.json':
        path.write_text(json.dumps(data,indent=2,ensure_ascii=True),encoding='utf-8');return
    if path.suffix.casefold()!='.csv':raise ValueError('Snapshot exports support .csv and .json')
    network='connections' in data;records=data.get('connections' if network else 'dns_observations',[])
    fields=['process_name','pid','process_start_time','process_key','executable_path','parent_pid','parent_process','parent_executable_path',
        'signature','signer','sha256','executable_size','executable_created','executable_modified','process_metadata_status',
        'protocol','local_ip','local_port','remote_ip','remote_port','state','direction','direction_source',
        'remote_hostnames','hostname_basis','dns_correlation_confidence','dns_correlation_events','first_observed','observed_at','observed_duration_s','source',
        'process_risk_score','process_risk_level','process_confidence','connection_risk_score','connection_risk_level','connection_confidence',
        'detection_status','connection_indicators','indicators','collection_gaps'] if network else [
        'event_id','timestamp','timestamp_epoch','process_name','pid','process_key','image','domain','query_type','response',
        'query_status','security_indicator','source','raw_event']
    metadata=['record_type','schema','collection_timestamp','export_timestamp','scope','record_count','range','filters','limitations']
    def cell(value):
        if isinstance(value,(dict,list)):return safe_cell(json.dumps(value,ensure_ascii=True))
        return '' if value is None else safe_cell(value)
    with path.open('w',encoding='utf-8-sig',newline='') as handle:
        writer=csv.DictWriter(handle,fieldnames=metadata+fields);writer.writeheader()
        common={key:cell(data.get(key)) for key in metadata if key!='record_type'}
        for record in records:
            writer.writerow({**common,'record_type':'connection' if network else 'dns_observation',**{k:cell(record.get(k)) for k in fields}})
        if not records:writer.writerow({**common,'record_type':'empty_snapshot_metadata'})


def export_snapshot(data,path):
    """Install a complete export atomically; an error must not leave a partial report."""
    path=Path(path)
    if path.suffix.casefold() not in {'.csv','.json'}:raise ValueError('Snapshot exports support .csv and .json')
    descriptor,temporary=tempfile.mkstemp(prefix='.sentinel-export-',suffix=path.suffix,dir=path.parent)
    os.close(descriptor);temporary=Path(temporary)
    try:
        _write_snapshot(data,temporary);os.replace(temporary,path)
    finally:
        if temporary.exists():temporary.unlink()
