"""Generate explicitly synthetic artifacts. Never called by production startup."""
import json
import sys
from dataclasses import asdict
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from sentinel.config import Config
from sentinel.detection import Detector
from sentinel.model import Connection, Process
from sentinel.reports import LIMITATIONS, export


def main():
    directory = Path(__file__).resolve().parents[1]/'samples'
    directory.mkdir(exist_ok=True)
    p = Process(4242, 1792022400, 'synthetic-agent.exe', r'C:\Synthetic\Temp\synthetic-agent.exe',
                signature='NotSigned', sha256='0'*64, gaps=['Synthetic executable: no such file was executed'])
    d = Detector(Config())
    events = []
    for i in range(8):
        c = Connection(1792022500+i*60, p, '192.0.2.10', 50000+i, '203.0.113.25', 443)
        d.observe(c)
        events.append({'id': i+1, 'time': c.time, 'kind': 'synthetic_new_flow', 'process_key': p.key, 'payload': asdict(c)})
    risk = d.analyze(p, 1792022950, [])
    data = {'schema': 'sentinel.report.v1', 'generated_at': '2026-10-15T00:00:00+00:00',
        'synthetic': True, 'range': {'start': 1792022400, 'end': 1792023000},
        'limitations': LIMITATIONS+['All addresses are reserved documentation ranges. Hash is a placeholder. No real detection is claimed.'],
        'alerts': [{'id': 'SYNTHETIC-ONLY', 'time': 1792022920, 'last_seen': 1792022920,
            'process_key': p.key, 'score': risk['score'], 'level': risk['level'], 'status': 'open',
            'payload': {'process': asdict(p), **risk}}],
        'events': events, 'reputation': [], 'audit': []}
    for extension in ('json', 'csv', 'html', 'md'):
        export(data, directory/f'synthetic-report.{extension}')
    print('Generated four clearly marked synthetic sample reports')


if __name__ == '__main__':
    main()
