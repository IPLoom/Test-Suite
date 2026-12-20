import json
import uuid
from datetime import datetime, timezone
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

from app.core.db import commit, get_connection
from app.core.dns_db import commit_dns, get_dns_connection
from app.routers.analytics import get_date_range
from app.services.devices import merge_devices
from app.services.workers.scheduler import active_tasks
from app.utilities.mac_lookup import get_vendor_from_api, is_randomized_mac


def test_discovery_scan_endpoint(client, auth_header):
    with patch("app.services.discovery.DiscoveryService.rapid_scan_v2", new=AsyncMock(return_value=[{"ip": "192.168.1.50", "status": "NEW"}])):
        res = client.post("/api/v1/discovery/scan", headers=auth_header)
        assert res.status_code == 200
        assert res.json()[0]["ip"] == "192.168.1.50"


def test_mqtt_test_endpoint(client, auth_header):
    with patch("app.routers.mqtt.MQTTManager.get_instance") as mock_inst:
        mgr = MagicMock()
        mgr.test_connection.return_value = (True, "Connected successfully")
        mock_inst.return_value = mgr
        res = client.post(
            "/api/v1/mqtt/test",
            headers=auth_header,
            json={"broker": "192.168.1.10", "port": 1883},
        )
        assert res.status_code == 200
        assert res.json()["success"] is True


def test_devices_lookup_vendor_endpoint(client, auth_header):
    dev_id = str(uuid.uuid4())
    conn = get_connection()
    try:
        conn.execute(
            "INSERT INTO devices (id, ip, mac, name, display_name, status) VALUES (?, '192.168.80.1', 'dc:a6:32:11:22:33', 'rpi', 'RPi', 'online')",
            [dev_id],
        )
        commit(conn)
    finally:
        conn.close()

    with patch("app.utilities.mac_lookup.get_vendor_from_api", new=AsyncMock(return_value="Raspberry Pi Trading Ltd")):
        res = client.post(f"/api/v1/devices/{dev_id}/lookup-vendor", headers=auth_header)
        assert res.status_code == 200
        assert res.json()["vendor"] == "Raspberry Pi Trading Ltd"


def test_integration_sync_overlap_returns_409(client, auth_header):
    conn = get_connection()
    try:
        conn.execute(
            "INSERT OR REPLACE INTO integrations (name, config) VALUES ('adguard', ?)",
            [json.dumps({"url": "http://192.168.1.2", "username": "admin", "password": "pw", "enabled": True})],
        )
        conn.execute(
            "INSERT OR REPLACE INTO integrations (name, config) VALUES ('tailscale', ?)",
            [json.dumps({"api_key": "tskey-1", "tailnet": "-", "enabled": True})],
        )
        commit(conn)
    finally:
        conn.close()

    active_tasks.add("adguard")
    active_tasks.add("tailscale")
    try:
        assert client.post("/api/v1/integrations/adguard/sync", headers=auth_header).status_code == 409
        assert client.post("/api/v1/integrations/tailscale/sync", headers=auth_header).status_code == 409
    finally:
        active_tasks.discard("adguard")
        active_tasks.discard("tailscale")


def test_openwrt_reserve_sets_ip_type_reserved(client, auth_header):
    dev_id = str(uuid.uuid4())
    mac = "aa:bb:cc:dd:ee:88"
    conn = get_connection()
    try:
        conn.execute(
            "INSERT INTO devices (id, ip, mac, name, display_name, status) VALUES (?, '192.168.1.88', ?, 'dev88', 'Dev88', 'online')",
            [dev_id, mac],
        )
        conn.execute(
            "INSERT OR REPLACE INTO integrations (name, config) VALUES ('openwrt', ?)",
            [json.dumps({"url": "http://192.168.1.1", "username": "root", "password": "pw", "enabled": True})],
        )
        conn.execute("INSERT OR REPLACE INTO config (key, value) VALUES ('openwrt_verified', 'true')")
        commit(conn)
    finally:
        conn.close()

    with patch("app.routers.integrations.openwrt.OpenWRTClient.reserve_ip", return_value=True):
        res = client.post(
            f"/api/v1/integrations/openwrt/devices/{mac}/reserve",
            headers=auth_header,
            json={"ip": "192.168.1.188", "hostname": "dev88"},
        )
        assert res.status_code == 200

    conn = get_connection()
    try:
        row = conn.execute("SELECT ip, ip_type FROM devices WHERE id = ?", [dev_id]).fetchone()
        assert row == ("192.168.1.188", "reserved")
    finally:
        conn.close()


@pytest.mark.asyncio
async def test_mac_lookup_skips_randomized_macs():
    assert is_randomized_mac("da:a1:19:00:11:22") is True
    assert is_randomized_mac("02:11:22:33:44:55") is True
    assert is_randomized_mac("dc:a6:32:11:22:33") is False

    with patch("app.utilities.mac_lookup.httpx.AsyncClient") as mock_http:
        vendor = await get_vendor_from_api("da:a1:19:00:11:22")
        assert vendor is None
        mock_http.assert_not_called()


def test_analytics_get_date_range_preserves_utc_tzinfo():
    now = datetime(2026, 12, 20, 12, 0, tzinfo=timezone.utc)
    for r in ("24h", "yesterday", "7d", "30d", "3m", "mtd", "last_month", "ytd", "1y", "all"):
        start, end, _, _ = get_date_range(r, now=now)
        assert start.tzinfo == timezone.utc, f"range={r} start lost tzinfo"
        assert end.tzinfo == timezone.utc, f"range={r} end lost tzinfo"


def test_merge_devices_merges_overlapping_wifi_and_dns_hourly_weighted():
    target_id = str(uuid.uuid4())
    source_id = str(uuid.uuid4())
    hour = datetime(2026, 1, 1, 10, 0, 0)

    conn = get_connection()
    try:
        conn.execute(
            "INSERT INTO devices (id, ip, mac, name, display_name, status) VALUES (?, '192.168.90.1', 'aa:bb:cc:dd:ee:90', 't', 'Target', 'online')",
            [target_id],
        )
        conn.execute(
            "INSERT INTO devices (id, ip, mac, name, display_name, status) VALUES (?, '192.168.90.2', 'aa:bb:cc:dd:ee:91', 's', 'Source', 'offline')",
            [source_id],
        )
        conn.execute(
            "INSERT INTO wifi_signal_hourly (hour, device_id, min_rssi, avg_rssi, max_rssi, samples) VALUES (?, ?, -70, -60.0, -50, 2)",
            [hour, target_id],
        )
        conn.execute(
            "INSERT INTO wifi_signal_hourly (hour, device_id, min_rssi, avg_rssi, max_rssi, samples) VALUES (?, ?, -80, -80.0, -80, 2)",
            [hour, source_id],
        )
        commit(conn)
    finally:
        conn.close()

    conn_dns = get_dns_connection()
    try:
        conn_dns.execute(
            "INSERT INTO dns_device_hourly (hour, device_id, total_queries, blocked_queries, avg_response_ms) VALUES (?, ?, 2, 1, 20.0)",
            [hour, target_id],
        )
        conn_dns.execute(
            "INSERT INTO dns_device_hourly (hour, device_id, total_queries, blocked_queries, avg_response_ms) VALUES (?, ?, 2, 0, 60.0)",
            [hour, source_id],
        )
        commit_dns(conn_dns)
    finally:
        conn_dns.close()

    merge_devices(target_id, source_id)

    conn = get_connection()
    try:
        wh = conn.execute(
            "SELECT min_rssi, avg_rssi, max_rssi, samples FROM wifi_signal_hourly WHERE device_id = ? AND hour = ?",
            [target_id, hour],
        ).fetchone()
        assert wh == (-80, pytest.approx(-70.0), -50, 4)
    finally:
        conn.close()

    conn_dns = get_dns_connection()
    try:
        dh = conn_dns.execute(
            "SELECT total_queries, blocked_queries, avg_response_ms FROM dns_device_hourly WHERE device_id = ? AND hour = ?",
            [target_id, hour],
        ).fetchone()
        assert dh == (4, 1, pytest.approx(40.0))
    finally:
        conn_dns.close()
