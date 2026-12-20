from datetime import timedelta

from app.core.date_utils import now as utc_now
from app.core.db import get_connection, commit


def _seed_devices():
    now_dt = utc_now()
    conn = get_connection()
    try:
        rows = [
            # Old veteran online (120d old, seen now; real Synology OUI)
            ("dev-vet", "192.168.1.10", "00:11:32:00:00:01", "nas", "Home NAS", "server",
             now_dt - timedelta(days=120), now_dt, "Synology", "server", "online", True),
            # Brand new device (< 24h, randomized MAC: 0x02 bit set)
            ("dev-new", "192.168.1.50", "02:aa:bb:cc:dd:01", "iphone", "Guest iPhone", "phone",
             now_dt - timedelta(hours=3), now_dt, "Apple", "smartphone", "online", False),
            # Stale offline device (offline 25 days, randomized MAC)
            ("dev-stale-25", "192.168.1.60", "06:11:22:33:44:55", "old-phone", "Old Phone", "phone",
             now_dt - timedelta(days=45), now_dt - timedelta(days=25), "Unknown", "smartphone", "offline", False),
            # Offline 10 days (not stale at default 20d, stale at 5d)
            ("dev-off-10", "192.168.1.61", "00:11:22:33:44:66", "laptop", "Work Laptop", "laptop",
             now_dt - timedelta(days=30), now_dt - timedelta(days=10), "Dell", "laptop", "offline", True),
        ]
        for r in rows:
            conn.execute("""
                INSERT INTO devices (id, ip, mac, name, display_name, device_type, first_seen, last_seen, vendor, icon, status, is_trusted)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """, list(r))
        commit(conn)
    finally:
        conn.close()


def test_device_lifecycle_default_threshold_and_facts(client, auth_header):
    _seed_devices()

    # global_stats includes stale_count and stale_days=20
    res_list = client.get("/api/v1/devices/?limit=1", headers=auth_header)
    assert res_list.status_code == 200, res_list.text
    gs = res_list.json()["global_stats"]
    assert gs["stale_days"] == 20
    assert gs["stale_count"] == 1
    assert gs["new_24h"] == 1

    # /lifecycle returns full breakdown and facts
    res = client.get("/api/v1/devices/lifecycle", headers=auth_header)
    assert res.status_code == 200, res.text
    data = res.json()
    assert data["stale_days"] == 20
    assert data["summary"]["total"] == 4
    assert data["summary"]["stale_count"] == 1
    assert data["summary"]["new_24h"] == 1
    assert data["summary"]["randomized_mac_count"] == 2
    assert data["summary"]["randomized_stale_count"] == 1

    assert [d["id"] for d in data["stale_devices"]] == ["dev-stale-25"]
    assert data["stale_devices"][0]["offline_days"] >= 25
    assert [d["id"] for d in data["new_devices"]] == ["dev-new"]

    facts = data["facts"]
    assert facts["oldest_device"]["id"] == "dev-vet"
    assert facts["newest_device"]["id"] == "dev-new"
    assert facts["longest_offline"]["id"] == "dev-stale-25"
    assert sum(b["count"] for b in facts["age_buckets"]) == 4


def test_device_lifecycle_configurable_threshold_and_disable(client, auth_header):
    _seed_devices()

    # Lower threshold to 5 days -> both dev-stale-25 and dev-off-10 are stale
    r = client.post("/api/v1/config/", json={"stale_device_days": "5"}, headers=auth_header)
    assert r.status_code == 200

    res = client.get("/api/v1/devices/lifecycle", headers=auth_header)
    assert res.status_code == 200
    data = res.json()
    assert data["stale_days"] == 5
    assert [d["id"] for d in data["stale_devices"]] == ["dev-stale-25", "dev-off-10"]

    # Disable with 0 -> no stale devices reported
    r2 = client.post("/api/v1/config/", json={"stale_device_days": "0"}, headers=auth_header)
    assert r2.status_code == 200

    res2 = client.get("/api/v1/devices/lifecycle", headers=auth_header)
    assert res2.status_code == 200
    assert res2.json()["stale_days"] == 0
    assert res2.json()["stale_devices"] == []
    assert client.get("/api/v1/devices/?limit=1", headers=auth_header).json()["global_stats"]["stale_count"] == 0
