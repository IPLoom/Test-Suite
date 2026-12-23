import io
import threading
import time
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import patch

import duckdb
import pytest

from app.core.db import close_shared_connection, commit, get_connection
from app.core.dns_db import get_dns_connection
from app.services.maintenance.retention import _delete_in_day_batches, _rollup_wifi_chunk, rollup_and_prune_dns


def test_close_shared_connection_drains_active_cursor():
    """close_shared_connection() must wait for an in-flight cursor to close before closing _shared_conn."""
    conn = get_connection()
    close_started = threading.Event()
    close_finished = threading.Event()

    def _closer():
        close_started.set()
        close_shared_connection(drain_timeout=5.0)
        close_finished.set()

    t = threading.Thread(target=_closer)
    t.start()
    close_started.wait(timeout=2.0)
    time.sleep(0.15)
    # While cursor is still open, close_shared_connection must still be waiting
    assert not close_finished.is_set()
    # Cursor can still execute safely before closing
    assert conn.execute("SELECT 1").fetchone()[0] == 1
    conn.close()

    t.join(timeout=3.0)
    assert close_finished.is_set()


def test_commit_commits_explicit_cursor_transaction():
    """commit(conn) must commit an explicit transaction opened on that cursor."""
    dev_id = str(uuid.uuid4())
    conn = get_connection()
    try:
        conn.execute("BEGIN TRANSACTION")
        conn.execute(
            "INSERT INTO devices (id, ip, mac, name, display_name, status) VALUES (?, '10.99.0.1', 'aa:bb:cc:dd:ee:99', 'txn', 'Txn', 'online')",
            [dev_id],
        )
        commit(conn)
    finally:
        conn.close()

    verify = get_connection()
    try:
        row = verify.execute("SELECT name FROM devices WHERE id = ?", [dev_id]).fetchone()
        assert row == ("txn",)
    finally:
        verify.close()


def test_restore_rejects_corrupt_duckdb_without_destroying_live_db(client, auth_header):
    """Uploading corrupt bytes as .duckdb must return 400 and leave existing DB intact."""
    dev_id = str(uuid.uuid4())
    conn = get_connection()
    try:
        conn.execute(
            "INSERT INTO devices (id, ip, mac, name, display_name, status) VALUES (?, '10.99.0.2', 'aa:bb:cc:dd:ee:98', 'keepme', 'KeepMe', 'online')",
            [dev_id],
        )
        commit(conn)
    finally:
        conn.close()

    res = client.post(
        "/api/v1/system/restore",
        headers=auth_header,
        files={"file": ("corrupt.duckdb", io.BytesIO(b"not a valid duckdb file"), "application/octet-stream")},
    )
    assert res.status_code == 400

    conn = get_connection()
    try:
        row = conn.execute("SELECT name FROM devices WHERE id = ?", [dev_id]).fetchone()
        assert row == ("keepme",)
    finally:
        conn.close()


def test_restore_rejects_duckdb_missing_core_tables(client, auth_header, tmp_path):
    """A valid DuckDB file lacking IPLoom core tables must be rejected before touching live DB."""
    empty_db = tmp_path / "other.duckdb"
    c = duckdb.connect(str(empty_db))
    c.execute("CREATE TABLE unrelated (id INT)")
    c.close()

    res = client.post(
        "/api/v1/system/restore",
        headers=auth_header,
        files={"file": ("other.duckdb", io.BytesIO(empty_db.read_bytes()), "application/octet-stream")},
    )
    assert res.status_code == 400
    assert "missing required table" in res.text.lower()


def test_rollup_wifi_null_rssi_does_not_inject_zero():
    """Merging a NULL rssi row into wifi_signal_hourly must not pull avg_rssi toward 0."""
    dev_id = str(uuid.uuid4())
    old_ts = datetime(2025, 1, 1, 10, 15, 0)
    hour_ts = datetime(2025, 1, 1, 10, 0, 0)

    conn = get_connection()
    try:
        conn.execute(
            "INSERT INTO wifi_signal_hourly (hour, device_id, min_rssi, avg_rssi, max_rssi, samples) VALUES (?, ?, -60, -60.0, -60, 2)",
            [hour_ts, dev_id],
        )
        conn.execute(
            "INSERT INTO wifi_signal_history (id, device_id, timestamp, rssi, band, source) VALUES (?, ?, ?, NULL, '5GHz', 'openwrt')",
            [str(uuid.uuid4()), dev_id, old_ts],
        )
        _rollup_wifi_chunk(conn, datetime(2025, 1, 2, 0, 0, 0), datetime(2024, 12, 1, 0, 0, 0))
        row = conn.execute(
            "SELECT avg_rssi, samples FROM wifi_signal_hourly WHERE device_id = ? AND hour = ?",
            [dev_id, hour_ts],
        ).fetchone()
        assert row[0] == pytest.approx(-60.0)
        assert row[1] == 3
    finally:
        conn.close()


def test_delete_in_day_batches_rolls_back_rollup_on_delete_failure():
    """If DELETE fails after before_delete rollup, the rollup INSERT must be rolled back (no double-count)."""
    dev_id = str(uuid.uuid4())
    old_ts = datetime(2025, 1, 1, 10, 15, 0)
    cutoff = datetime(2025, 1, 2, 0, 0, 0)

    conn = get_connection()
    try:
        conn.execute(
            "INSERT INTO wifi_signal_history (id, device_id, timestamp, rssi, band, source) VALUES (?, ?, ?, -55, '5GHz', 'openwrt')",
            [str(uuid.uuid4()), dev_id, old_ts],
        )
        with patch("app.services.maintenance.retention._delete_count", side_effect=RuntimeError("simulated disk error")):
            with pytest.raises(RuntimeError, match="simulated disk error"):
                _delete_in_day_batches(
                    conn,
                    "wifi_signal_history",
                    "timestamp",
                    cutoff,
                    before_delete=lambda batch_end: _rollup_wifi_chunk(conn, batch_end, datetime(2024, 12, 1, 0, 0, 0)),
                )

        # Rollup must have been rolled back, and raw row must still exist
        hourly_count = conn.execute(
            "SELECT COUNT(*) FROM wifi_signal_hourly WHERE device_id = ?", [dev_id]
        ).fetchone()[0]
        raw_count = conn.execute(
            "SELECT COUNT(*) FROM wifi_signal_history WHERE device_id = ?", [dev_id]
        ).fetchone()[0]
        assert hourly_count == 0
        assert raw_count == 1
    finally:
        conn.close()


def test_dns_rollup_null_response_time_does_not_inject_zero():
    """Merging NULL response_time rows into dns_device_hourly must preserve existing avg_response_ms."""
    dev_id = str(uuid.uuid4())
    old_ts = datetime(2025, 1, 1, 10, 15, 0)
    hour_ts = datetime(2025, 1, 1, 10, 0, 0)

    conn_dns = get_dns_connection()
    try:
        conn_dns.execute("INSERT OR IGNORE INTO dns_domains (domain) VALUES ('nulltest.example.com')")
        dom_id = conn_dns.execute("SELECT id FROM dns_domains WHERE domain = 'nulltest.example.com'").fetchone()[0]
        conn_dns.execute(
            "INSERT INTO dns_device_hourly (hour, device_id, total_queries, blocked_queries, avg_response_ms) VALUES (?, ?, 2, 0, 40.0)",
            [hour_ts, dev_id],
        )
        conn_dns.execute(
            "INSERT INTO dns_logs (timestamp, device_id, domain_id, status, response_time, is_blocked) VALUES (?, ?, ?, 'OK', NULL, FALSE)",
            [old_ts, dev_id, dom_id],
        )
        rollup_and_prune_dns(conn_dns, dns_days=10, now=datetime(2025, 1, 20, 0, 0, 0, tzinfo=timezone.utc))
        row = conn_dns.execute(
            "SELECT total_queries, avg_response_ms FROM dns_device_hourly WHERE device_id = ? AND hour = ?",
            [dev_id, hour_ts],
        ).fetchone()
        assert row[0] == 3
        assert row[1] == pytest.approx(40.0)
    finally:
        conn_dns.close()
