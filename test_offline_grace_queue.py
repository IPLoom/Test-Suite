"""Tests for strict scan-only presence and the in-memory offline grace queue."""

import asyncio
from datetime import timedelta

from app.core.date_utils import now as utc_now
from app.core.db import commit, get_connection
from app.services.devices import (
    _pending_offline,
    clear_pending_offline,
    enqueue_pending_offline,
    get_pending_offline,
    recalculate_device_status,
)
from app.services.workers.offline_monitor import process_pending_offline_once


def _seed_device(conn, dev_id: str, ip: str, mac: str, status: str = "online", last_seen=None):
    ts = last_seen or utc_now().replace(tzinfo=None)
    conn.execute(
        "INSERT INTO devices (id, ip, mac, name, display_name, status, last_seen, first_seen) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
        [dev_id, ip, mac, dev_id, f"Device {dev_id}", status, ts, ts],
    )


def _set_source(conn, dev_id: str, source: str, status: str, last_seen):
    conn.execute(
        "INSERT OR REPLACE INTO device_discovery_sources (device_id, source, last_seen, status, attributes) VALUES (?, ?, ?, ?, '{}')",
        [dev_id, source, last_seen, status],
    )


def _reset_queue():
    _pending_offline.clear()


def test_enrich_only_sources_do_not_hold_device_online(client, auth_header):
    _reset_queue()
    now = utc_now().replace(tzinfo=None)
    conn = get_connection()
    try:
        _seed_device(conn, "dev-enrich", "192.168.1.50", "AA:BB:CC:DD:EE:01", status="online", last_seen=now)
        _set_source(conn, "dev-enrich", "ping_scan", "offline", now - timedelta(minutes=2))
        _set_source(conn, "dev-enrich", "openwrt", "online", now)
        _set_source(conn, "dev-enrich", "deco", "online", now)
        _set_source(conn, "dev-enrich", "adguard", "online", now)

        # First miss with grace=5 -> queued, stays online, 0 history rows
        outcome = recalculate_device_status(conn, "dev-enrich", grace_minutes=5)
        assert outcome == "pending"
        assert conn.execute("SELECT status FROM devices WHERE id = 'dev-enrich'").fetchone()[0] == "online"
        assert conn.execute("SELECT COUNT(*) FROM device_status_history WHERE device_id = 'dev-enrich'").fetchone()[0] == 0
        assert "dev-enrich" in get_pending_offline()

        # Simulate grace elapsed while openwrt/deco/adguard remain 'online'
        first_ts = now - timedelta(minutes=6)
        _pending_offline["dev-enrich"] = first_ts
        outcome2 = recalculate_device_status(conn, "dev-enrich", grace_minutes=5)
        assert outcome2 == "offline"
        assert conn.execute("SELECT status FROM devices WHERE id = 'dev-enrich'").fetchone()[0] == "offline"
        assert "dev-enrich" not in get_pending_offline()

        # History changed_at equals first_ts (not now)
        hist = conn.execute(
            "SELECT status, changed_at FROM device_status_history WHERE device_id = 'dev-enrich'"
        ).fetchall()
        assert len(hist) == 1
        assert hist[0][0] == "offline"
        assert abs((hist[0][1].replace(tzinfo=None) - first_ts).total_seconds()) < 2

        # last_seen retains max_last_seen (from fresh enrichment source `now`)
        ls = conn.execute("SELECT last_seen FROM devices WHERE id = 'dev-enrich'").fetchone()[0].replace(tzinfo=None)
        assert abs((ls - now).total_seconds()) < 5
        commit(conn)
    finally:
        conn.close()
        _reset_queue()


def test_silent_recovery_inside_grace_window_leaves_no_flap_history(client, auth_header):
    _reset_queue()
    now = utc_now().replace(tzinfo=None)
    conn = get_connection()
    try:
        _seed_device(conn, "dev-flap", "192.168.1.51", "AA:BB:CC:DD:EE:02", status="online", last_seen=now)
        _set_source(conn, "dev-flap", "ping_scan", "offline", now)

        assert recalculate_device_status(conn, "dev-flap", grace_minutes=5) == "pending"
        assert "dev-flap" in get_pending_offline()

        # Recovers before grace window expires
        _set_source(conn, "dev-flap", "ping_scan", "online", now)
        outcome = recalculate_device_status(conn, "dev-flap", grace_minutes=5)
        assert outcome is None
        assert "dev-flap" not in get_pending_offline()
        assert conn.execute("SELECT status FROM devices WHERE id = 'dev-flap'").fetchone()[0] == "online"
        assert conn.execute("SELECT COUNT(*) FROM device_status_history WHERE device_id = 'dev-flap'").fetchone()[0] == 0
        commit(conn)
    finally:
        conn.close()
        _reset_queue()


def test_grace_zero_marks_offline_immediately(client, auth_header):
    _reset_queue()
    now = utc_now().replace(tzinfo=None)
    conn = get_connection()
    try:
        _seed_device(conn, "dev-zero", "192.168.1.52", "AA:BB:CC:DD:EE:03", status="online", last_seen=now)
        _set_source(conn, "dev-zero", "ping_scan", "offline", now)

        assert recalculate_device_status(conn, "dev-zero", grace_minutes=0) == "offline"
        assert conn.execute("SELECT status FROM devices WHERE id = 'dev-zero'").fetchone()[0] == "offline"
        assert "dev-zero" not in get_pending_offline()
        assert conn.execute("SELECT COUNT(*) FROM device_status_history WHERE device_id = 'dev-zero'").fetchone()[0] == 1
        commit(conn)
    finally:
        conn.close()
        _reset_queue()


def test_pending_offline_endpoint_and_deleted_device_cleanup(client, auth_header):
    _reset_queue()
    now = utc_now().replace(tzinfo=None)
    conn = get_connection()
    try:
        _seed_device(conn, "dev-api", "192.168.1.53", "AA:BB:CC:DD:EE:04", status="online", last_seen=now)
        enqueue_pending_offline("dev-api", now - timedelta(seconds=90))
        enqueue_pending_offline("dev-deleted", now - timedelta(seconds=120))
        commit(conn)
    finally:
        conn.close()

    resp = client.get("/api/v1/devices/pending-offline", headers=auth_header)
    assert resp.status_code == 200
    data = resp.json()
    assert data["grace_minutes"] == 5
    assert len(data["items"]) == 1
    item = data["items"][0]
    assert item["device_id"] == "dev-api"
    assert item["ip"] == "192.168.1.53"
    assert item["elapsed_seconds"] >= 85
    assert item["remaining_seconds"] > 0

    summary = asyncio.run(process_pending_offline_once())
    assert summary["dropped"] >= 1
    assert "dev-deleted" not in get_pending_offline()
    clear_pending_offline("dev-api")
    _reset_queue()
