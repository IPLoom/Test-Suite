import io
import uuid
from datetime import datetime

from app.core.db import get_connection, commit


def _insert_device(device_id: str | None = None, ip: str = "192.168.1.99", mac: str = "aa:bb:cc:dd:ee:99") -> str:
    dev_id = device_id or str(uuid.uuid4())
    conn = get_connection()
    try:
        conn.execute(
            """
            INSERT INTO devices (id, ip, mac, name, display_name, status)
            VALUES (?, ?, ?, 'test-dev', 'Test Device', 'online')
            """,
            [dev_id, ip, mac],
        )
        commit()
    finally:
        conn.close()
    return dev_id


def test_set_device_quota_insert_and_upsert(client, auth_header):
    dev_id = _insert_device()

    # Initial create
    res1 = client.post(
        f"/api/v1/internet-quotas/devices/{dev_id}",
        headers=auth_header,
        json={"device_id": dev_id, "limit_bytes": 100_000_000, "period_hours": 24, "enabled": True},
    )
    assert res1.status_code == 200, res1.text
    assert res1.json()["limit_bytes"] == 100_000_000

    # Upsert (triggers ON CONFLICT path)
    res2 = client.post(
        f"/api/v1/internet-quotas/devices/{dev_id}",
        headers=auth_header,
        json={"device_id": dev_id, "limit_bytes": 250_000_000, "period_hours": 12, "enabled": False},
    )
    assert res2.status_code == 200, res2.text
    assert res2.json()["limit_bytes"] == 250_000_000
    assert res2.json()["period_hours"] == 12
    assert res2.json()["enabled"] is False


def test_system_backup_and_restore_endpoints(client, auth_header):
    backup_res = client.get("/api/v1/system/backup", headers=auth_header)
    assert backup_res.status_code == 200, backup_res.text
    backup_bytes = backup_res.content
    assert len(backup_bytes) > 0

    # Restore valid backup
    restore_res = client.post(
        "/api/v1/system/restore",
        headers=auth_header,
        files={"file": ("backup.duckdb", io.BytesIO(backup_bytes), "application/octet-stream")},
    )
    assert restore_res.status_code == 200, restore_res.text

    # Reject non-duckdb / empty restore upload
    bad_res = client.post(
        "/api/v1/system/restore",
        headers=auth_header,
        files={"file": ("bad.txt", io.BytesIO(b""), "text/plain")},
    )
    assert bad_res.status_code == 400


def test_delete_all_devices_factory_reset(client, auth_header):
    _insert_device(ip="192.168.1.101", mac="aa:bb:cc:dd:01:01")
    _insert_device(ip="192.168.1.102", mac="aa:bb:cc:dd:01:02")

    res = client.delete("/api/v1/devices/", headers=auth_header)
    assert res.status_code == 200, res.text

    conn = get_connection()
    try:
        count = conn.execute("SELECT COUNT(*) FROM devices").fetchone()[0]
        assert count == 0
    finally:
        conn.close()


def test_overnight_schedule_day_of_week():
    from app.services.internet_schedules import is_schedule_active

    # Friday-only (weekday 4) overnight block: 22:00 -> 06:00
    # Friday 02:00 MUST NOT match (that's Thursday night's spillover)
    assert is_schedule_active("22:00", "06:00", "4", datetime(2026, 12, 18, 2, 0)) is False
    # Friday 23:00 MUST match
    assert is_schedule_active("22:00", "06:00", "4", datetime(2026, 12, 18, 23, 0)) is True
    # Saturday 02:00 MUST match (Friday night's spillover)
    assert is_schedule_active("22:00", "06:00", "4", datetime(2026, 12, 19, 2, 0)) is True
    # Saturday 06:00 MUST NOT match (end is exclusive)
    assert is_schedule_active("22:00", "06:00", "4", datetime(2026, 12, 19, 6, 0)) is False

    # Same-day window: Friday 09:00 -> 17:00
    assert is_schedule_active("09:00", "17:00", "4", datetime(2026, 12, 18, 12, 0)) is True
    assert is_schedule_active("09:00", "17:00", "4", datetime(2026, 12, 19, 12, 0)) is False


def test_analytics_has_no_duplicate_routes():
    from app.routers.analytics import router as analytics_router

    seen = set()
    duplicates = []
    for route in analytics_router.routes:
        key = (route.path, tuple(sorted(route.methods or [])))
        if key in seen:
            duplicates.append(key)
        seen.add(key)
    assert duplicates == [], f"Duplicate routes found: {duplicates}"
