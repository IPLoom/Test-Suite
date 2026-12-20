import asyncio
from unittest.mock import patch
import pytest

from app.core.db import get_connection, commit
from app.services.devices import format_mac, batch_upsert_devices
from app.services.integrations.tailscale import TailscaleClient


def test_format_mac_canonical_lowercase():
    assert format_mac("AA-BB-CC-DD-EE-FF") == "aa:bb:cc:dd:ee:ff"
    assert format_mac("aa:bb:cc:dd:ee:ff") == "aa:bb:cc:dd:ee:ff"
    assert format_mac("AABBCCDDEEFF") == "aa:bb:cc:dd:ee:ff"
    assert format_mac("unknown") == ""
    assert format_mac("not-a-mac") == ""


def test_dhcp_ip_reuse_does_not_hijack_existing_mac():
    """Scanning a new MAC on an IP previously held by another MAC must create a new device."""
    ids_a = asyncio.run(batch_upsert_devices([{"ip": "192.168.1.50", "mac": "AA:BB:CC:DD:EE:01", "hostname": "dev-a", "ports": []}]))
    ids_b = asyncio.run(batch_upsert_devices([{"ip": "192.168.1.50", "mac": "AA:BB:CC:DD:EE:02", "hostname": "dev-b", "ports": []}]))

    assert len(ids_a) == 1 and len(ids_b) == 1
    assert ids_a[0] != ids_b[0]

    conn = get_connection()
    try:
        row_a = conn.execute("SELECT mac FROM devices WHERE id = ?", [ids_a[0]]).fetchone()
        row_b = conn.execute("SELECT mac FROM devices WHERE id = ?", [ids_b[0]]).fetchone()
        assert row_a[0] == "aa:bb:cc:dd:ee:01"
        assert row_b[0] == "aa:bb:cc:dd:ee:02"
    finally:
        conn.close()


def test_unique_mac_index_blocks_duplicates_but_allows_nulls():
    conn = get_connection()
    try:
        conn.execute("INSERT INTO devices (id, ip, mac, status) VALUES ('u-1', '10.0.0.1', 'aa:bb:cc:00:00:01', 'online')")
        with pytest.raises(Exception):
            conn.execute("INSERT INTO devices (id, ip, mac, status) VALUES ('u-2', '10.0.0.2', 'aa:bb:cc:00:00:01', 'online')")
        # Multiple NULL MACs (L3 hosts) must remain allowed
        conn.execute("INSERT INTO devices (id, ip, mac, status) VALUES ('u-null-1', '10.0.0.10', NULL, 'online')")
        conn.execute("INSERT INTO devices (id, ip, mac, status) VALUES ('u-null-2', '10.0.0.11', NULL, 'online')")
        commit()
    finally:
        conn.close()


def test_device_merge_moves_history_ports_vpn_nodes_and_deletes_source(client, auth_header):
    conn = get_connection()
    try:
        conn.execute("INSERT INTO devices (id, ip, mac, name, display_name, status) VALUES ('dev-target', '192.168.1.10', 'aa:bb:cc:11:22:33', 'nas', 'NAS', 'online')")
        conn.execute("INSERT INTO devices (id, ip, mac, name, display_name, vendor, status) VALUES ('dev-source', '192.168.1.11', NULL, 'nas-old', 'NAS Old', 'Synology', 'offline')")
        conn.execute("INSERT INTO device_ports (device_id, port, protocol, service) VALUES ('dev-source', 22, 'tcp', 'ssh')")
        conn.execute("INSERT INTO device_status_history (id, device_id, status) VALUES ('h-1', 'dev-source', 'online')")
        conn.execute("INSERT INTO device_discovery_sources (device_id, source, status, attributes) VALUES ('dev-source', 'openwrt', 'online', '{}')")
        conn.execute("INSERT INTO vpn_nodes (id, provider, node_id, device_id, ip, hostname, status) VALUES ('vpn-1', 'tailscale', 'n-1', 'dev-source', '100.64.0.5', 'nas', 'online')")
        commit()
    finally:
        conn.close()

    res = client.post("/api/v1/devices/dev-target/merge", json={"source_id": "dev-source"}, headers=auth_header)
    assert res.status_code == 200
    assert res.json()["target_id"] == "dev-target"

    # Source should be gone, target should have merged vendor, port, history, and vpn_node
    assert client.get("/api/v1/devices/dev-source", headers=auth_header).status_code == 404
    target = client.get("/api/v1/devices/dev-target", headers=auth_header).json()
    assert target["vendor"] == "Synology"
    assert any(p["port"] == 22 for p in target["open_ports"])
    assert len(target["vpn_nodes"]) == 1
    assert target["vpn_nodes"][0]["ip"] == "100.64.0.5"


def test_tailscale_auto_link_manual_patch_and_delete_unlink(client, auth_header):
    conn = get_connection()
    try:
        conn.execute("INSERT INTO devices (id, ip, mac, name, display_name, status) VALUES ('lan-1', '192.168.1.40', 'aa:bb:cc:44:55:66', 'workstation', 'Workstation', 'online')")
        conn.execute("INSERT INTO devices (id, ip, mac, name, display_name, status) VALUES ('lan-2', '192.168.1.41', 'aa:bb:cc:44:55:77', 'pi-hole', 'Pi-hole', 'online')")
        commit()
    finally:
        conn.close()

    mock_ts_devices = [
        {
            "nodeId": "node-ep",
            "hostname": "other-name",
            "addresses": ["100.100.1.1"],
            "endpoints": ["192.168.1.40:41641", "203.0.113.5:41641"],
            "os": "linux",
            "clientVersion": "1.72.0",
            "lastSeen": "2099-01-01T00:00:00Z",
        },
        {
            "nodeId": "node-host",
            "hostname": "pi-hole",
            "addresses": ["100.100.1.2"],
            "endpoints": [],
            "os": "linux",
            "clientVersion": "1.72.0",
            "lastSeen": "2099-01-01T00:00:00Z",
        },
        {
            "nodeId": "node-remote",
            "hostname": "cloud-vps",
            "addresses": ["100.100.1.3"],
            "endpoints": ["198.51.100.10:41641"],
            "os": "linux",
            "clientVersion": "1.72.0",
            "lastSeen": "2099-01-01T00:00:00Z",
        },
    ]

    ts_client = TailscaleClient("fake-key", "example.com")
    with patch.object(ts_client, "get_devices", return_value=mock_ts_devices):
        assert ts_client.sync() is True

    nodes = client.get("/api/v1/integrations/tailscale/devices", headers=auth_header).json()
    by_node = {n["node_id"]: n for n in nodes}
    assert by_node["node-ep"]["device_id"] == "lan-1"
    assert by_node["node-host"]["device_id"] == "lan-2"
    assert by_node["node-remote"]["device_id"] is None

    # Device details returns linked vpn_nodes
    dev1 = client.get("/api/v1/devices/lan-1", headers=auth_header).json()
    assert len(dev1["vpn_nodes"]) == 1
    assert dev1["vpn_nodes"][0]["ip"] == "100.100.1.1"

    # Manual link + unlink via PATCH
    remote_id = by_node["node-remote"]["id"]
    assert client.patch(f"/api/v1/integrations/tailscale/devices/{remote_id}", json={"device_id": "lan-1"}, headers=auth_header).status_code == 200
    assert len(client.get("/api/v1/devices/lan-1", headers=auth_header).json()["vpn_nodes"]) == 2

    assert client.patch(f"/api/v1/integrations/tailscale/devices/{remote_id}", json={"device_id": None}, headers=auth_header).status_code == 200
    assert len(client.get("/api/v1/devices/lan-1", headers=auth_header).json()["vpn_nodes"]) == 1

    # Deleting LAN device unlinks vpn_node instead of deleting it
    assert client.delete("/api/v1/devices/lan-1", headers=auth_header).status_code == 200
    nodes_after = client.get("/api/v1/integrations/tailscale/devices", headers=auth_header).json()
    by_node_after = {n["node_id"]: n for n in nodes_after}
    assert by_node_after["node-ep"]["device_id"] is None


def test_legacy_db_upgrade_migrates_vpn_nodes_and_dedups_mixed_case_macs():
    """Simulate an existing production DB without vpn_nodes.device_id and with duplicate mixed-case MACs."""
    from app.core.db import init_db
    conn = get_connection()
    try:
        conn.execute("DROP INDEX IF EXISTS idx_devices_mac_unique")
        conn.execute("DROP INDEX IF EXISTS idx_vpn_nodes_device_id")
        conn.execute("DROP TABLE IF EXISTS vpn_nodes")
        conn.execute("""
            CREATE TABLE vpn_nodes (
                id TEXT PRIMARY KEY,
                provider TEXT NOT NULL,
                node_id TEXT NOT NULL,
                ip TEXT NOT NULL,
                hostname TEXT,
                os TEXT,
                client_version TEXT,
                last_seen TIMESTAMP,
                status TEXT DEFAULT 'offline',
                is_trusted BOOLEAN DEFAULT FALSE
            )
        """)
        conn.execute("INSERT INTO devices (id, ip, mac, is_trusted, status) VALUES ('leg-keep', '192.168.1.70', 'AA:BB:CC:99:88:77', TRUE, 'online')")
        conn.execute("INSERT INTO devices (id, ip, mac, is_trusted, status) VALUES ('leg-drop', '192.168.1.71', 'aa:bb:cc:99:88:77', FALSE, 'offline')")
        conn.execute("INSERT INTO device_status_history (id, device_id, status) VALUES ('leg-h1', 'leg-drop', 'online')")
        commit()
    finally:
        conn.close()

    # Must not crash when schema.sql + migrate_db() run against legacy DB
    init_db()

    conn = get_connection()
    try:
        rows = conn.execute("SELECT id, mac FROM devices WHERE LOWER(mac) = 'aa:bb:cc:99:88:77'").fetchall()
        assert rows == [("leg-keep", "aa:bb:cc:99:88:77")]
        hist = conn.execute("SELECT device_id FROM device_status_history WHERE id = 'leg-h1'").fetchone()
        assert hist == ("leg-keep",)
        vpn_cols = [c[1] for c in conn.execute("PRAGMA table_info('vpn_nodes')").fetchall()]
        assert "device_id" in vpn_cols
    finally:
        conn.close()


def test_tailscale_cgnat_ip_does_not_overwrite_lan_ip():
    from app.services.devices import choose_preferred_ip, pick_lan_ipv4, batch_upsert_devices

    assert choose_preferred_ip("192.168.0.11", "100.88.12.34") == "192.168.0.11"
    assert choose_preferred_ip("192.168.0.11", "169.254.1.5") == "192.168.0.11"
    assert choose_preferred_ip("192.168.0.11", "0.0.0.0") == "192.168.0.11"
    assert choose_preferred_ip("192.168.0.11", "192.168.0.25") == "192.168.0.25"
    assert pick_lan_ipv4(["100.88.12.34", "192.168.0.11"]) == "192.168.0.11"

    conn = get_connection()
    try:
        conn.execute(
            "INSERT INTO devices (id, ip, mac, is_trusted, status) VALUES ('lan-11', '192.168.0.11', 'aa:bb:cc:00:00:11', TRUE, 'online')"
        )
        commit()
    finally:
        conn.close()

    asyncio.run(batch_upsert_devices([{"ip": "100.99.10.20", "mac": "aa:bb:cc:00:00:11", "hostname": "nas", "ports": []}]))

    conn = get_connection()
    try:
        ip = conn.execute("SELECT ip FROM devices WHERE id = 'lan-11'").fetchone()[0]
        assert ip == "192.168.0.11"
    finally:
        conn.close()


def test_timezone_config_validation_and_system_now(client, auth_header):
    from app.core.date_utils import get_system_now

    bad = client.put("/api/v1/config/timezone", json={"value": "Not/A_Zone"}, headers=auth_header)
    assert bad.status_code == 400

    ok = client.put("/api/v1/config/timezone", json={"value": "Asia/Kolkata"}, headers=auth_header)
    assert ok.status_code == 200
    assert ok.json()["value"] == "Asia/Kolkata"

    now_ist = get_system_now()
    assert now_ist.tzinfo is not None
    assert now_ist.utcoffset().total_seconds() == 5.5 * 3600

    # Clearing timezone override is allowed
    cleared = client.put("/api/v1/config/timezone", json={"value": ""}, headers=auth_header)
    assert cleared.status_code == 200
    assert cleared.json()["value"] == ""

    # DuckDB child cursors returned by get_connection() must inherit global UTC timezone
    conn = get_connection()
    try:
        tz = conn.execute("SELECT current_setting('TimeZone')").fetchone()[0]
        assert tz == "UTC"
    finally:
        conn.close()
