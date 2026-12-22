"""Tests for DNS heatmap, status/flap heatmap, anomaly baseline flags, and device compare endpoints."""
from datetime import datetime, timedelta, timezone

from app.core.db import get_connection, commit
from app.core.dns_db import get_dns_connection, commit_dns


def _seed_devices():
    conn = get_connection()
    now = datetime.now(timezone.utc).replace(tzinfo=None)
    try:
        conn.execute(
            "INSERT INTO devices (id, ip, name, display_name, status, last_seen) VALUES (?, ?, ?, ?, 'online', ?)",
            ["dev-1", "192.168.0.10", "nas", "NAS Box", now],
        )
        conn.execute(
            "INSERT INTO devices (id, ip, name, display_name, status, last_seen) VALUES (?, ?, ?, ?, 'online', ?)",
            ["dev-2", "192.168.0.20", "iot", "Door Sensor", now],
        )
        conn.execute(
            "INSERT INTO device_traffic_history (id, device_id, timestamp, rx_bytes, tx_bytes, down_rate, up_rate) VALUES (?, ?, ?, ?, ?, ?, ?)",
            ["t-1", "dev-1", now - timedelta(hours=1), 100, 50, 50_000_000, 10_000_000],
        )
        conn.execute(
            "INSERT INTO device_status_history (id, device_id, status, changed_at) VALUES (?, ?, 'offline', ?)",
            ["s-1", "dev-2", now - timedelta(hours=1)],
        )
        conn.execute(
            "INSERT INTO device_status_history (id, device_id, status, changed_at) VALUES (?, ?, 'offline', ?)",
            ["s-2", "dev-2", now - timedelta(hours=1, minutes=5)],
        )
        commit(conn)
    finally:
        conn.close()


def _seed_dns():
    conn = get_dns_connection()
    now = datetime.now(timezone.utc).replace(tzinfo=None)
    hour_ago = (now - timedelta(hours=1)).replace(minute=0, second=0, microsecond=0)
    two_days_ago = (now - timedelta(days=2)).replace(minute=0, second=0, microsecond=0)
    try:
        conn.execute(
            "INSERT INTO dns_domains (id, domain, category, is_blocked, first_seen, last_seen) VALUES (9001, 'example.com', 'general', FALSE, ?, ?) ON CONFLICT DO NOTHING",
            [now, now],
        )
        # Raw log row (recent)
        for i in range(12):
            conn.execute(
                "INSERT INTO dns_logs (timestamp, device_id, domain_id, status, query_type, client_ip, response_time, is_blocked) VALUES (?, 'dev-1', 9001, 'Processed', 'A', '192.168.0.10', 5, ?)",
                [hour_ago + timedelta(minutes=i), i < 3],
            )
        # Hourly rollup row (older)
        conn.execute(
            "INSERT INTO dns_device_hourly (hour, device_id, total_queries, blocked_queries) VALUES (?, 'dev-2', 20, 8) ON CONFLICT DO NOTHING",
            [two_days_ago],
        )
        commit_dns(conn)
    finally:
        conn.close()


def test_dns_heatmap_modes_and_tz(client, auth_header):
    _seed_devices()
    _seed_dns()

    res_total = client.get("/api/v1/analytics/dns/heatmap?range=7d&tz_offset=330&mode=total", headers=auth_header)
    assert res_total.status_code == 200
    data = res_total.json()
    assert len(data) == 7
    assert len(data[0]["data"]) == 24
    grand_total = sum(p["y"] for row in data for p in row["data"])
    assert grand_total == 32  # 12 raw + 20 rolled-up

    res_blocked = client.get("/api/v1/analytics/dns/heatmap?range=7d&tz_offset=0&mode=blocked", headers=auth_header)
    assert res_blocked.status_code == 200
    grand_blocked = sum(p["y"] for row in res_blocked.json() for p in row["data"])
    assert grand_blocked == 11  # 3 raw + 8 rolled-up

    res_rate = client.get("/api/v1/analytics/dns/heatmap?range=7d&tz_offset=0&mode=block_rate", headers=auth_header)
    assert res_rate.status_code == 200
    assert any(p["y"] > 0 for row in res_rate.json() for p in row["data"])


def test_status_flap_heatmap(client, auth_header):
    _seed_devices()
    res = client.get("/api/v1/analytics/status/heatmap?range=7d&tz_offset=0", headers=auth_header)
    assert res.status_code == 200
    data = res.json()
    assert len(data) == 7
    total_drops = sum(p["y"] for row in data for p in row["data"])
    assert total_drops == 2


def test_device_compare_traffic_and_dns(client, auth_header):
    _seed_devices()
    _seed_dns()

    r_tr = client.get("/api/v1/analytics/compare?device_ids=dev-1,dev-2,dev-3,dev-4&metric=traffic&range=7d", headers=auth_header)
    assert r_tr.status_code == 200
    body = r_tr.json()
    # Enforces max 3 devices
    assert len(body["series"]) == 3
    assert body["series"][0]["name"] == "NAS Box"
    assert len(body["series"][0]["data"]) >= 1

    r_dns = client.get("/api/v1/analytics/compare?device_ids=dev-1,dev-2&metric=dns&range=7d", headers=auth_header)
    assert r_dns.status_code == 200
    dns_series = r_dns.json()["series"]
    assert len(dns_series) == 2
    assert sum(p["value"] for p in dns_series[0]["data"]) == 12
    assert sum(p["value"] for p in dns_series[1]["data"]) == 20


def test_custom_date_range_parsing():
    from app.routers.analytics import get_date_range

    start, end, bucket, trunc = get_date_range("custom:2026-12-01,2026-12-02")
    assert start.year == 2026 and start.month == 12 and start.day == 1
    assert end.day == 2 and end.hour == 23
    assert trunc == "hour"

    # Reversed bounds auto-swap; wide span buckets by day
    s2, e2, _, t2 = get_date_range("custom:2026-12-20,2026-12-01")
    assert s2 < e2
    assert t2 == "day"
