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


def test_parse_conntrack_keeps_largest_flows_when_capped():
    lines = [
        f"tcp 6 100 ESTABLISHED src=192.168.0.50 dst=1.1.1.1 sport={1000+i} dport=443 packets=1 bytes=10 src=1.1.1.1 dst=192.168.0.50 sport=443 dport={1000+i} packets=1 bytes={i} [ASSURED]"
        for i in range(1, 6)
    ]
    with patch.object(cu, "MAX_TRACKED_FLOWS", 2):
        flows = cu.parse_conntrack_output("\n".join(lines))
    assert len(flows) == 2
    assert [f["rx_bytes"] for f in flows] == [5, 4]


def test_get_app_byte_usage_uses_naive_utc_and_collapses_etld1():
    captured_params = []

    class _FakeDnsConn:
        def execute(self, sql, params):
            captured_params.extend(params)

            class _R:
                def fetchall(self):
                    return [
                        ("dev-1", "a.cdn.example.com", 1000, 100),
                        ("dev-1", "b.cdn.example.com", 2000, 200),
                    ]

            return _R()

        def close(self):
            pass

    class _FakeMainConn:
        def execute(self, sql, params):
            class _R:
                def fetchall(self):
                    return [("dev-1", "Phone")]

            return _R()

        def close(self):
            pass

    start_aware = datetime(2026, 12, 24, 18, 0, tzinfo=timezone.utc)
    end_aware = datetime(2026, 12, 25, 18, 0, tzinfo=timezone.utc)

    with patch.object(cu, "get_dns_connection", return_value=_FakeDnsConn()), \
         patch.object(cu, "get_connection", return_value=_FakeMainConn()):
        res = cu.get_app_byte_usage(start_dt=start_aware, end_dt=end_aware)

    assert captured_params[0].tzinfo is None
    assert captured_params[1].tzinfo is None
    assert captured_params[0] == datetime(2026, 12, 24, 18, 0)
    assert captured_params[1] == datetime(2026, 12, 25, 18, 0)
    assert len(res["apps"]) == 1
    assert res["apps"][0]["app"] == "example.com"
    assert res["apps"][0]["total_bytes"] == 3300


def test_parse_drained_flows_filters_and_swaps_rx_tx():
    raw = """
192.168.0.50 142.250.193.78 1500 185000
192.168.0.50 192.168.0.1 500 2000
bad line
192.168.0.50 1.1.1.1 0 0
192.168.0.50 1.1.1.1 400 3200
"""
    parsed = cu.parse_drained_flows(raw)
    assert parsed == [
        ("192.168.0.50", "142.250.193.78", 185000, 1500),
        ("192.168.0.50", "1.1.1.1", 3200, 400),
    ]


def test_record_drained_flows_upserts_without_state_file():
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
    now = datetime(2026, 12, 25, 5, 30, tzinfo=timezone.utc)
    with patch.object(cu, "get_connection", return_value=_FakeMainConn()), \
         patch.object(cu, "get_dns_connection", return_value=dns_conn), \
         patch.object(cu, "commit_dns", lambda c: None):
        stats = cu.record_drained_flows(
            [("192.168.0.50", "142.250.193.78", 185000, 1500)],
            now_utc=now,
        )

    assert stats["flows"] == 1
    assert stats["mapped_bytes"] == 186500
    assert stats["unmapped_bytes"] == 0
    assert dns_conn.inserted[0][0] == datetime(2026, 12, 25, 5, 0)
    assert dns_conn.inserted[0][1] == "dev-1"
    assert dns_conn.inserted[0][3] == 185000
    assert dns_conn.inserted[0][4] == 1500


def test_asn_fallback_normalizes_and_caches_without_overwriting():
    cu._asn_miss_cache.clear()
    fake_resp = type("_Resp", (), {
        "ok": True,
        "json": lambda self: [
            {"query": "57.144.33.32", "status": "success", "org": "Facebook, Inc.", "isp": "Facebook", "as": "AS32934 Facebook, Inc."},
            {"query": "108.159.46.38", "status": "success", "org": "Amazon CloudFront", "isp": "Amazon", "as": "AS16509 Amazon.com, Inc."},
            {"query": "203.0.113.9", "status": "fail"},
        ],
    })()
    with patch.object(cu.requests, "post", return_value=fake_resp):
        tags = cu._lookup_asn_providers(["57.144.33.32", "108.159.46.38", "203.0.113.9"])

    assert tags == {
        "57.144.33.32": "cdn:Meta",
        "108.159.46.38": "cdn:AWS",
    }
    assert "203.0.113.9" in cu._asn_miss_cache

    # Display mapping turns cdn:<Provider> into clean name + CDN / Network category
    class _FakeDnsConn:
        def execute(self, sql, params):
            class _R:
                def fetchall(self):
                    return [("dev-1", "cdn:Meta", 5000, 1000)]
            return _R()

        def close(self):
            pass

    class _FakeMainConn:
        def execute(self, sql, params):
            class _R:
                def fetchall(self):
                    return [("dev-1", "Phone")]

                def fetchone(self):
                    return (6000,)
            return _R()

        def close(self):
            pass

    with patch.object(cu, "get_dns_connection", return_value=_FakeDnsConn()), \
         patch.object(cu, "get_connection", return_value=_FakeMainConn()):
        res = cu.get_app_byte_usage(
            datetime(2026, 12, 25, 0, 0, tzinfo=timezone.utc),
            datetime(2026, 12, 25, 6, 0, tzinfo=timezone.utc),
        )
    assert res["apps"][0]["app"] == "Meta"
    assert res["apps"][0]["category"] == "CDN / Network"
    assert res["apps"][0]["total_bytes"] == 6000
