from datetime import timedelta
from unittest.mock import AsyncMock, MagicMock, patch

from app.core.date_utils import now as utc_now
from app.core.db import get_connection, commit
from app.routers.ssh_profiles import parse_host_telemetry
from app.services.dns_threat_feed import parse_hostfile_domains


def test_groups_notes_tags_and_shared_policies(client, auth_header):
    now_dt = utc_now()
    conn = get_connection()
    try:
        conn.execute(
            "INSERT INTO devices (id, ip, mac, name, display_name, status, first_seen, last_seen) VALUES (?, ?, ?, ?, ?, 'online', ?, ?)",
            ["d1", "192.168.1.20", "00:11:22:33:44:01", "tablet", "Kids Tablet", now_dt, now_dt],
        )
        conn.execute(
            "INSERT INTO devices (id, ip, mac, name, display_name, status, first_seen, last_seen) VALUES (?, ?, ?, ?, ?, 'online', ?, ?)",
            ["d2", "192.168.1.21", "00:11:22:33:44:02", "switch", "Switch", now_dt, now_dt],
        )
        commit(conn)
    finally:
        conn.close()

    # Create group & assign devices
    r_grp = client.post("/api/v1/groups/", json={"name": "Kids", "kind": "person"}, headers=auth_header)
    assert r_grp.status_code == 200, r_grp.text
    gid = r_grp.json()["id"]

    r_asg = client.post(f"/api/v1/groups/{gid}/devices", json={"device_ids": ["d1", "d2"]}, headers=auth_header)
    assert r_asg.status_code == 200
    assert r_asg.json()["assigned"] == 2

    # Update device notes & tags
    r_upd = client.patch("/api/v1/devices/d1", json={"notes": "Living room", "tags": ["kids", "wifi"]}, headers=auth_header)
    assert r_upd.status_code == 200, r_upd.text
    assert r_upd.json()["notes"] == "Living room"
    assert r_upd.json()["tags"] == ["kids", "wifi"]

    # Filter devices by tag & group_id
    r_tag = client.get("/api/v1/devices/?tag=kids", headers=auth_header)
    assert r_tag.status_code == 200
    assert [d["id"] for d in r_tag.json()["items"]] == ["d1"]

    r_gf = client.get(f"/api/v1/devices/?group_id={gid}", headers=auth_header)
    assert r_gf.status_code == 200
    assert len(r_gf.json()["items"]) == 2

    # Group schedule & shared quota CRUD
    r_sc = client.post(
        f"/api/v1/groups/{gid}/schedules",
        json={"name": "Bedtime", "start_time": "21:00", "end_time": "07:00", "days": "0,1,2,3,4"},
        headers=auth_header,
    )
    assert r_sc.status_code == 200

    r_q = client.post(
        f"/api/v1/groups/{gid}/quota",
        json={"limit_bytes": 1024 * 1024 * 500, "period_hours": 24, "enabled": True},
        headers=auth_header,
    )
    assert r_q.status_code == 200

    groups = client.get("/api/v1/groups/", headers=auth_header).json()
    assert groups[0]["device_count"] == 2
    assert groups[0]["schedule_count"] == 1
    assert groups[0]["quota"]["limit_bytes"] == 1024 * 1024 * 500


def test_merge_suggestions_and_ipam_conflicts(client, auth_header):
    now_dt = utc_now()
    conn = get_connection()
    try:
        # Pair 1: rotated randomized MAC with same hostname
        conn.execute(
            "INSERT INTO devices (id, ip, mac, name, display_name, device_type, vendor, status, first_seen, last_seen) VALUES (?, ?, ?, ?, ?, 'phone', 'Apple', 'online', ?, ?)",
            ["p-new", "192.168.1.80", "02:aa:bb:cc:dd:01", "alice-iphone", "Alice iPhone", now_dt, now_dt],
        )
        conn.execute(
            "INSERT INTO devices (id, ip, mac, name, display_name, device_type, vendor, status, first_seen, last_seen) VALUES (?, ?, ?, ?, ?, 'phone', 'Apple', 'offline', ?, ?)",
            ["p-old", "192.168.1.80", "06:aa:bb:cc:dd:02", "alice-iphone", "Alice iPhone", now_dt - timedelta(days=5), now_dt - timedelta(days=2)],
        )
        commit(conn)
    finally:
        conn.close()

    r_sug = client.get("/api/v1/devices/merge-suggestions", headers=auth_header)
    assert r_sug.status_code == 200, r_sug.text
    sugs = r_sug.json()["suggestions"]
    assert len(sugs) == 1
    assert sugs[0]["target"]["id"] == "p-new"
    assert sugs[0]["source"]["id"] == "p-old"

    # Same IP shared by 2 MACs -> IPAM conflict
    r_ipam = client.get("/api/v1/devices/ipam", headers=auth_header)
    assert r_ipam.status_code == 200
    assert any(c["ip"] == "192.168.1.80" for c in r_ipam.json()["conflicts"])


def test_service_monitors_speedtest_and_health_score(client, auth_header):
    # Create HTTP monitor
    r_m = client.post(
        "/api/v1/monitors/",
        json={"name": "Local Web", "kind": "http", "target": "http://192.168.1.10:8123", "expected_status": 200},
        headers=auth_header,
    )
    assert r_m.status_code == 200, r_m.text
    mid = r_m.json()["id"]

    mock_resp = MagicMock(status_code=200)
    mock_client = AsyncMock()
    mock_client.__aenter__.return_value = mock_client
    mock_client.get = AsyncMock(return_value=mock_resp)

    with patch("app.services.workers.service_monitor.httpx.AsyncClient", return_value=mock_client):
        r_p = client.post(f"/api/v1/monitors/{mid}/probe", headers=auth_header)
        assert r_p.status_code == 200
        assert r_p.json()["up"] is True

    mons = client.get("/api/v1/monitors/", headers=auth_header).json()
    assert len(mons) == 1
    assert mons[0]["latest"]["up"] is True

    # Health Score
    r_sc = client.get("/api/v1/analytics/security/score", headers=auth_header)
    assert r_sc.status_code == 200
    assert 0 <= r_sc.json()["score"] <= 100
    assert r_sc.json()["grade"] in ("A", "B", "C", "D")


def test_diagnostics_wol_schedules_threat_feed_backup_and_telemetry(client, auth_header):
    # WoL schedule CRUD
    r_w = client.post(
        "/api/v1/tools/wol-schedules",
        json={"name": "Wake NAS", "mac": "00:11:32:aa:bb:cc", "time_hhmm": "02:00", "days": "6"},
        headers=auth_header,
    )
    assert r_w.status_code == 200
    assert len(client.get("/api/v1/tools/wol-schedules", headers=auth_header).json()) == 1

    # Threat feed hostfile parser
    parsed_domains = parse_hostfile_domains("# comment\n127.0.0.1 evil.example.com\n0.0.0.0 bad.test\n127.0.0.1 localhost\n")
    assert parsed_domains == ["evil.example.com", "bad.test"]

    # Off-site backup encrypted config & masking (Google Drive)
    r_ob = client.put(
        "/api/v1/system/offsite-backup",
        json={
            "enabled": True,
            "provider": "gdrive",
            "keep_last": 5,
            "gdrive_client_id": "cid-123",
            "gdrive_client_secret": "sec-xyz",
            "gdrive_refresh_token": "ref-abc",
            "gdrive_folder_id": "fld-1",
        },
        headers=auth_header,
    )
    assert r_ob.status_code == 200, r_ob.text
    assert r_ob.json()["gdrive_client_secret"] == "******"
    assert r_ob.json()["gdrive_refresh_token"] == "******"

    # SSH host telemetry parser
    sample_out = """
===LOAD===
0.42 0.35 0.28 1/120 1234
===UPTIME===
86400.5 170000.0
===MEM===
MemTotal:        4096000 kB
MemAvailable:    2048000 kB
===DISK===
/dev/mmcblk0p2 30000000 12000000 18000000 40% /
===DOCKER===
iploom|Up 2 days
adguard|Up 5 days
"""
    tel = parse_host_telemetry(sample_out)
    assert tel["load_1m"] == 0.42
    assert tel["uptime_seconds"] == 86400
    assert tel["mem_used_pct"] == 50.0
    assert tel["disk_used_pct"] == 40.0
    assert len(tel["containers"]) == 2
