"""Unit tests for OpenWrt conntrack parser and delta tracking."""

from datetime import datetime, timezone
from pathlib import Path
from unittest.mock import patch

from app.services import conntrack_usage as cu


SAMPLE_CONNTRACK = """
tcp      6 431999 ESTABLISHED src=192.168.0.50 dst=142.250.193.78 sport=51234 dport=443 packets=12 bytes=1500 src=142.250.193.78 dst=192.168.0.50 sport=443 dport=51234 packets=120 bytes=185000 [ASSURED] mark=0 use=1
udp      17 179 src=192.168.0.50 dst=1.1.1.1 sport=54000 dport=443 packets=4 bytes=400 src=1.1.1.1 dst=192.168.0.50 sport=443 dport=54000 packets=8 bytes=3200 mark=0 use=1
tcp      6 100 ESTABLISHED src=192.168.0.50 dst=192.168.0.1 sport=51235 dport=80 packets=5 bytes=500 src=192.168.0.1 dst=192.168.0.50 sport=80 dport=51235 packets=5 bytes=2000 [ASSURED] mark=0 use=1
tcp      6 100 ESTABLISHED src=142.250.193.78 dst=192.168.0.50 sport=443 dport=51236 packets=5 bytes=500 src=192.168.0.50 dst=142.250.193.78 sport=51236 dport=443 packets=5 bytes=2000 [ASSURED] mark=0 use=1
tcp      6 100 ESTABLISHED src=192.168.0.50 dst=142.250.193.78 sport=51237 dport=443 packets=0 bytes=0 src=142.250.193.78 dst=192.168.0.50 sport=443 dport=51237 packets=0 bytes=0 [ASSURED] mark=0 use=1
"""


def test_parse_conntrack_filters_to_outbound_lan_to_public():
    flows = cu.parse_conntrack_output(SAMPLE_CONNTRACK)
    assert len(flows) == 2

    tcp_flow = next(f for f in flows if f["proto"] == "tcp")
    assert tcp_flow["client_ip"] == "192.168.0.50"
    assert tcp_flow["remote_ip"] == "142.250.193.78"
    assert tcp_flow["tx_bytes"] == 1500
    assert tcp_flow["rx_bytes"] == 185000

    udp_flow = next(f for f in flows if f["proto"] == "udp")
    assert udp_flow["remote_ip"] == "1.1.1.1"
    assert udp_flow["tx_bytes"] == 400
    assert udp_flow["rx_bytes"] == 3200


def test_record_conntrack_flows_baseline_deltas_and_reset(tmp_path: Path):
    state_file = tmp_path / "conntrack_state.json"

    class _FakeMainConn:
        def execute(self, *a, **k):
            class _R:
                def fetchall(self):
                    return [("dev-1", "192.168.0.50")]
            return _R()

        def close(self):
            pass

    class _FakeDnsConn:
        def __init__(self):
            self.inserted = []

        def execute(self, *a, **k):
            class _R:
                def fetchall(self):
                    return [("142.250.193.78", "rr1---sn.googlevideo.com")]
            return _R()

        def executemany(self, sql, rows):
            self.inserted.extend(rows)

        def close(self):
            pass

    dns_conn = _FakeDnsConn()
    now = datetime(2026, 12, 24, 18, 30, tzinfo=timezone.utc)

    with patch.object(cu, "_state_path", return_value=state_file), \
         patch.object(cu, "get_connection", return_value=_FakeMainConn()), \
         patch.object(cu, "get_dns_connection", return_value=dns_conn), \
         patch.object(cu, "commit_dns", lambda c: None):

        # 1. Very first run sets baseline, inserts nothing (avoids huge historical spike)
        f1 = [{"key": "tcp|192.168.0.50|142.250.193.78|5000|443", "client_ip": "192.168.0.50", "remote_ip": "142.250.193.78", "proto": "tcp", "dport": "443", "tx_bytes": 1000, "rx_bytes": 5000}]
        r1 = cu.record_conntrack_flows(f1, now_utc=now)
        assert r1["mapped_bytes"] == 0
        assert dns_conn.inserted == []

        # 2. Second run records exact delta
        f2 = [{"key": "tcp|192.168.0.50|142.250.193.78|5000|443", "client_ip": "192.168.0.50", "remote_ip": "142.250.193.78", "proto": "tcp", "dport": "443", "tx_bytes": 1400, "rx_bytes": 8000}]
        r2 = cu.record_conntrack_flows(f2, now_utc=now)
        assert r2["mapped_bytes"] == 3400
        assert len(dns_conn.inserted) == 1
        assert dns_conn.inserted[0][1] == "dev-1"
        assert dns_conn.inserted[0][2] == "rr1---sn.googlevideo.com"
        assert dns_conn.inserted[0][3] == 3000  # rx delta
        assert dns_conn.inserted[0][4] == 400   # tx delta

        # 3. Counter reset (smaller than previous) records new value directly
        f3 = [{"key": "tcp|192.168.0.50|142.250.193.78|5000|443", "client_ip": "192.168.0.50", "remote_ip": "142.250.193.78", "proto": "tcp", "dport": "443", "tx_bytes": 200, "rx_bytes": 900}]
        r3 = cu.record_conntrack_flows(f3, now_utc=now)
        assert r3["mapped_bytes"] == 1100
