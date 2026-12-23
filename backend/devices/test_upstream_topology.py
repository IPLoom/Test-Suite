import json
from datetime import timedelta
from unittest.mock import patch

from app.core.date_utils import now as utc_now
from app.core.db import commit, get_connection
from app.services.devices import merge_devices, set_device_upstream
from app.services.integrations.deco import DecoClient
from app.services.integrations.openwrt import OpenWRTClient
from app.services.maintenance.retention import _estimate_expired_total, get_retention_config, run_retention_prune
from app.services.topology import TopologyService


def _seed_device(conn, dev_id: str, ip: str, mac: str | None, name: str, parent_id: str | None = None):
    now = utc_now()
    conn.execute(
        """
        INSERT INTO devices (id, ip, mac, name, display_name, device_type, first_seen, last_seen, status, attributes, parent_id)
        VALUES (?, ?, ?, ?, ?, 'Generic', ?, ?, 'online', '{}', ?)
        """,
        [dev_id, ip, mac, name, name, now, now, parent_id],
    )


def test_deco_auto_hubbing_and_transition_only_history():
    conn = get_connection()
    try:
        _seed_device(conn, "deco-master", "192.168.1.2", "aa:bb:cc:00:00:01", "Living Room Deco")
        _seed_device(conn, "deco-sat", "192.168.1.3", "aa:bb:cc:00:00:02", "Bedroom Deco")
        _seed_device(conn, "phone-1", "192.168.1.50", "aa:bb:cc:11:22:33", "Phone")
        commit(conn)
    finally:
        conn.close()

    nodes = [
        {"mac": "AA:BB:CC:00:00:01", "name": "Living Room Deco", "ip": "192.168.1.2", "role": "master"},
        {"mac": "AA:BB:CC:00:00:02", "name": "Bedroom Deco", "ip": "192.168.1.3", "role": "slave"},
    ]
    clients_by_node = {
        "AA:BB:CC:00:00:01": [
            {"mac": "AA:BB:CC:11:22:33", "ip": "192.168.1.50", "wire_type": "wireless", "band": "5G", "rssi": -58}
        ],
        "AA:BB:CC:00:00:02": [],
    }

    deco = DecoClient("192.168.1.2", "secret")
    with patch.object(deco, "login", return_value=True), \
         patch.object(deco, "get_deco_nodes", return_value=nodes), \
         patch.object(deco, "get_client_list", side_effect=lambda mac: clients_by_node.get(mac, [])):
        deco.sync()
        # Re-syncing identical topology should produce 0 duplicate transitions
        deco.sync()

    conn = get_connection()
    try:
        sat_parent = conn.execute("SELECT parent_id FROM devices WHERE id = 'deco-sat'").fetchone()[0]
        phone_parent = conn.execute("SELECT parent_id FROM devices WHERE id = 'phone-1'").fetchone()[0]
        assert sat_parent == "deco-master"
        assert phone_parent == "deco-master"

        sat_hist = conn.execute(
            "SELECT from_parent_id, to_parent_id, source FROM device_upstream_history WHERE device_id = 'deco-sat'"
        ).fetchall()
        phone_hist = conn.execute(
            "SELECT from_parent_id, to_parent_id, connection_type, band, rssi, source FROM device_upstream_history WHERE device_id = 'phone-1'"
        ).fetchall()
        assert sat_hist == [(None, "deco-master", "deco")]
        assert phone_hist == [(None, "deco-master", "wireless", "5GHz", -58, "deco")]

        # Self-link guard must be a no-op
        assert set_device_upstream(conn, "deco-master", "deco-master", source="deco") is False
    finally:
        conn.close()

    # Now roam phone-1 to Bedroom Deco
    clients_by_node_roam = {
        "AA:BB:CC:00:00:01": [],
        "AA:BB:CC:00:00:02": [
            {"mac": "AA:BB:CC:11:22:33", "ip": "192.168.1.50", "wire_type": "wireless", "band": "5G", "rssi": -64}
        ],
    }
    deco2 = DecoClient("192.168.1.2", "secret")
    with patch.object(deco2, "login", return_value=True), \
         patch.object(deco2, "get_deco_nodes", return_value=nodes), \
         patch.object(deco2, "get_client_list", side_effect=lambda mac: clients_by_node_roam.get(mac, [])):
        deco2.sync()

    conn = get_connection()
    try:
        phone_parent = conn.execute("SELECT parent_id FROM devices WHERE id = 'phone-1'").fetchone()[0]
        assert phone_parent == "deco-sat"
        hist_count = conn.execute("SELECT COUNT(*) FROM device_upstream_history WHERE device_id = 'phone-1'").fetchone()[0]
        assert hist_count == 2
    finally:
        conn.close()


def test_openwrt_auto_hubbing_yields_to_fresh_deco_and_reclaims_stale():
    conn = get_connection()
    try:
        _seed_device(conn, "wrt-router", "192.168.1.1", "00:11:22:33:44:01", "OpenWrt Router")
        _seed_device(conn, "deco-master", "192.168.1.2", "00:11:22:33:44:02", "Deco Master")
        _seed_device(conn, "wrt-only-client", "192.168.1.60", "aa:aa:aa:aa:aa:01", "IoT Sensor")
        _seed_device(conn, "deco-fresh-client", "192.168.1.61", "aa:aa:aa:aa:aa:02", "Laptop", parent_id="deco-master")
        _seed_device(conn, "deco-stale-client", "192.168.1.62", "aa:aa:aa:aa:aa:03", "Tablet", parent_id="deco-master")

        now = utc_now().replace(tzinfo=None)
        conn.execute(
            "INSERT INTO device_discovery_sources (device_id, source, last_seen, status, attributes) VALUES (?, 'deco', ?, 'online', '{}')",
            ["deco-fresh-client", now - timedelta(minutes=5)],
        )
        conn.execute(
            "INSERT INTO device_discovery_sources (device_id, source, last_seen, status, attributes) VALUES (?, 'deco', ?, 'online', '{}')",
            ["deco-stale-client", now - timedelta(minutes=90)],
        )
        commit(conn)
    finally:
        conn.close()

    wireless_assoc = {
        "aa:aa:aa:aa:aa:01": {"rssi": -61, "noise": -95, "rx_rate": 100, "tx_rate": 100, "band": "2.4GHz", "ssid": "HomeWiFi", "interface": "wlan0"},
        "aa:aa:aa:aa:aa:02": {"rssi": -70, "noise": -95, "rx_rate": 100, "tx_rate": 100, "band": "5GHz", "ssid": "HomeWiFi", "interface": "wlan1"},
        "aa:aa:aa:aa:aa:03": {"rssi": -66, "noise": -95, "rx_rate": 100, "tx_rate": 100, "band": "5GHz", "ssid": "HomeWiFi", "interface": "wlan1"},
    }

    wrt = OpenWRTClient("http://192.168.1.1", "root", "pass")
    with patch.object(wrt, "login", return_value=None), \
         patch.object(wrt, "get_dhcp_leases", return_value=[]), \
         patch.object(wrt, "get_static_leases", return_value={}), \
         patch.object(wrt, "get_wireless_devices", return_value=wireless_assoc), \
         patch.object(wrt, "get_traffic_stats", return_value={"deltas": {}, "totals": {}}), \
         patch.object(wrt, "get_arp_table", return_value={}):
        wrt.sync()

    conn = get_connection()
    try:
        # Wireless-only client (no DHCP lease, 0 traffic) still linked to OpenWrt router
        assert conn.execute("SELECT parent_id FROM devices WHERE id = 'wrt-only-client'").fetchone()[0] == "wrt-router"
        # Fresh Deco client stays on Deco
        assert conn.execute("SELECT parent_id FROM devices WHERE id = 'deco-fresh-client'").fetchone()[0] == "deco-master"
        # Stale Deco client (>45m) is reclaimed by OpenWrt
        assert conn.execute("SELECT parent_id FROM devices WHERE id = 'deco-stale-client'").fetchone()[0] == "wrt-router"
    finally:
        conn.close()


def test_manual_pin_precedence_and_release(client, auth_header):
    conn = get_connection()
    try:
        _seed_device(conn, "sw-1", "192.168.1.10", "aa:00:00:00:00:10", "Core Switch")
        _seed_device(conn, "deco-1", "192.168.1.2", "aa:00:00:00:00:02", "Deco")
        _seed_device(conn, "nas-1", "192.168.1.20", "aa:00:00:00:00:20", "NAS")
        commit(conn)
    finally:
        conn.close()

    # Manual pin via PATCH
    r = client.patch("/api/v1/devices/nas-1", json={"parent_id": "sw-1"}, headers=auth_header)
    assert r.status_code == 200
    assert r.json()["parent_id"] == "sw-1"
    assert r.json()["upstream_source"] == "manual"

    # Integration must NOT overwrite manual pin
    conn = get_connection()
    try:
        assert set_device_upstream(conn, "nas-1", "deco-1", source="deco") is False
        assert conn.execute("SELECT parent_id FROM devices WHERE id = 'nas-1'").fetchone()[0] == "sw-1"
    finally:
        conn.close()

    # Clearing parent_id to None releases pin back to auto
    r2 = client.put("/api/v1/devices/nas-1", json={"parent_id": None}, headers=auth_header)
    assert r2.status_code == 200
    assert r2.json()["parent_id"] is None

    conn = get_connection()
    try:
        assert set_device_upstream(conn, "nas-1", "deco-1", connection_type="wireless", band="5GHz", rssi=-60, source="deco") is True
        commit(conn)
    finally:
        conn.close()

    r3 = client.get("/api/v1/devices/nas-1", headers=auth_header)
    assert r3.status_code == 200
    assert r3.json()["upstream_source"] == "deco"


def test_topology_wireless_edge_enrichment_and_cycle_guards():
    conn = get_connection()
    try:
        _seed_device(conn, "gw", "192.168.1.1", "00:00:00:00:00:01", "Gateway")
        _seed_device(conn, "ap", "192.168.1.2", "00:00:00:00:00:02", "AP", parent_id="gw")
        _seed_device(conn, "dev-wifi", "192.168.1.30", "00:00:00:00:00:30", "WiFi Dev", parent_id="ap")
        # 3-node cycle: c1 -> c2 -> c3 -> c1
        _seed_device(conn, "c1", "192.168.1.41", "00:00:00:00:00:41", "C1", parent_id="c2")
        _seed_device(conn, "c2", "192.168.1.42", "00:00:00:00:00:42", "C2", parent_id="c3")
        _seed_device(conn, "c3", "192.168.1.43", "00:00:00:00:00:43", "C3", parent_id="c1")
        # Self-loop
        _seed_device(conn, "self-dev", "192.168.1.44", "00:00:00:00:00:44", "Self", parent_id="self-dev")

        now = utc_now().replace(tzinfo=None)
        conn.execute(
            "INSERT INTO device_discovery_sources (device_id, source, last_seen, status, attributes) VALUES (?, 'openwrt', ?, 'online', ?)",
            ["dev-wifi", now, json.dumps({"connection_type": "wireless", "wlan_band": "2.4GHz", "wlan_rssi": -72})],
        )
        conn.execute(
            "INSERT INTO device_discovery_sources (device_id, source, last_seen, status, attributes) VALUES (?, 'deco', ?, 'online', ?)",
            ["dev-wifi", now, json.dumps({"connection_type": "wireless", "wlan_band": "5GHz", "wlan_rssi": -55, "wlan_ssid": "Mesh5"})],
        )
        commit(conn)
    finally:
        conn.close()

    graph = TopologyService().get_graph()
    nodes = graph["nodes"]
    edges = graph["edges"]

    # Fresh Deco attributes win over OpenWrt
    assert nodes["dev-wifi"]["connection_type"] == "wireless"
    assert nodes["dev-wifi"]["wlan_band"] == "5GHz"
    assert nodes["dev-wifi"]["wlan_rssi"] == -55
    assert edges["edge_ap_dev-wifi"]["connection_type"] == "wireless"
    assert edges["edge_ap_dev-wifi"]["label"] == "5GHz"

    # Self-loop and 3-node cycle all fall back to gateway
    assert "edge_gw_self-dev" in edges
    assert "edge_gw_c1" in edges
    assert "edge_gw_c2" in edges
    assert "edge_gw_c3" in edges


def test_upstream_history_api_merge_delete_and_retention(client, auth_header):
    conn = get_connection()
    try:
        _seed_device(conn, "p1", "192.168.1.2", "11:00:00:00:00:01", "Parent One")
        _seed_device(conn, "p2", "192.168.1.3", "11:00:00:00:00:02", "Parent Two")
        _seed_device(conn, "d-target", "192.168.1.70", "11:00:00:00:00:70", "Target Device")
        _seed_device(conn, "d-source", "192.168.1.71", None, "Dup Device")

        set_device_upstream(conn, "d-source", "p1", connection_type="wireless", band="5GHz", rssi=-62, source="deco")
        set_device_upstream(conn, "d-source", "p2", connection_type="wireless", band="5GHz", rssi=-59, source="deco")
        # Also insert an expired row (120 days old) for retention test
        old_ts = utc_now() - timedelta(days=120)
        conn.execute(
            """
            INSERT INTO device_upstream_history (id, device_id, from_parent_id, to_parent_id, source, changed_at)
            VALUES ('old-row', 'd-target', NULL, 'p1', 'deco', ?)
            """,
            [old_ts],
        )
        commit(conn)
    finally:
        conn.close()

    # Merge d-source into d-target -> re-points device_id
    merge_devices("d-target", "d-source")

    # Delete p1 -> history referencing p1 should resolve to "Deleted device"
    del_res = client.delete("/api/v1/devices/p1", headers=auth_header)
    assert del_res.status_code == 200

    res = client.get("/api/v1/devices/d-target/upstream-history?limit=10", headers=auth_header)
    assert res.status_code == 200
    items = res.json()["items"]
    assert len(items) == 3
    assert items[0]["from_parent_name"] == "Deleted device"
    assert items[0]["to_parent_name"] == "Parent Two"

    # Retention estimate & prune remove the 120-day-old row
    conn = get_connection()
    try:
        cfg = get_retention_config(conn)
        est = _estimate_expired_total(conn, cfg, utc_now())
        assert est >= 1
    finally:
        conn.close()

    deleted = run_retention_prune()
    assert deleted["device_upstream_history"] == 1

    # delete_all_devices cleans up remaining history rows
    res_all = client.delete("/api/v1/devices/", headers=auth_header)
    assert res_all.status_code == 200
    conn = get_connection()
    try:
        assert conn.execute("SELECT COUNT(*) FROM device_upstream_history").fetchone()[0] == 0
    finally:
        conn.close()
