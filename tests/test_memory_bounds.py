from sentinel.config import Config
from sentinel.detection import Detector
from sentinel.model import Connection, Process


def test_stream_caps_and_destination_bounds():
    d = Detector(Config())
    d.MAX_STREAMS = 3
    d.MAX_DESTINATIONS_PER_PROCESS = 2
    p = Process(100, 1)
    for i in range(10):
        d.observe(Connection(100+i, p, '', i, f'203.0.113.{i+1}', 443, direction='outbound'))
        d.observe_dns(p.key, f'example{i}.test', 100+i)
    assert len(d.callbacks) == 3
    assert len(d.dns) == 3
    assert len(d.destinations[p.key]) == 2
