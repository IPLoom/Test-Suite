from datetime import timedelta

from app.core.date_utils import now as utc_now
from app.core.db import commit, get_connection
from app.core.dns_db import commit_dns, get_dns_connection
from app.services.maintenance import run_retention_prune


def _seed_old_and_recent_data():
    now = utc_now()
    old_100d = now - timedelta(days=100)
    mid_45d = now - timedelta(days=45)
    recent_1d = now - timedelta(days=1)

    conn = get_connection()
    try:
        # Scans: old completed (prune), old running (keep), recent completed (keep)
        conn.execute(
            """
            INSERT INTO scans (id, target, scan_type, status, created_at, finished_at)
            VALUES
                ('scan-old', '192.168.1.0/24', 'ping', 'completed', ?, ?),
                ('scan-running', '192.168.1.0/24', 'ping', 'running', ?, NULL),
                ('scan-recent', '192.168.1.0/24', 'ping', 'completed', ?, ?)
            """,
            [old_100d, old_100d, old_100d, recent_1d, recent_1d],
        )
        conn.execute(
            """
            INSERT INTO scan_results (id, scan_id, ip)
            VALUES
                ('sr-old', 'scan-old', '192.168.1.10'),
                ('sr-running', 'scan-running', '192.168.1.11'),
                ('sr-recent', 'scan-recent', '192.168.1.12')
            """
        )

        # Telemetry history (traffic, status, wifi)
        conn.execute(
            """
            INSERT INTO device_traffic_history (id, device_id, timestamp, rx_bytes, tx_bytes)
            VALUES ('t-old', 'dev1', ?, 100, 100), ('t-new', 'dev1', ?, 200, 200)
            """,
            [old_100d, recent_1d],
        )
        conn.execute(
            """
            INSERT INTO device_status_history (id, device_id, status, changed_at)
            VALUES ('s-old', 'dev1', 'online', ?), ('s-mid', 'dev1', 'offline', ?), ('s-new', 'dev1', 'online', ?)
            """,
            [old_100d, mid_45d, recent_1d],
        )
        conn.execute(
            """
            INSERT INTO wifi_signal_history (id, device_id, rssi, timestamp)
            VALUES ('w-old', 'dev1', -60, ?), ('w-new', 'dev1', -55, ?)
            """,
            [old_100d, recent_1d],
        )

        # Notifications
        conn.execute(
            """
            INSERT INTO notifications (id, type, message, level, created_at)
            VALUES
                ('n-old', 'system', 'Old msg', 'INFO', ?),
                ('n-new', 'system', 'New msg', 'INFO', ?)
            """,
            [old_100d, recent_1d],
        )
        commit()
    finally:
        conn.close()

    # DNS logs (in separate dns_logs.duckdb)
    conn_dns = get_dns_connection()
    try:
        conn_dns.execute("INSERT INTO dns_domains (domain) VALUES ('example.com')")
        domain_id = conn_dns.execute("SELECT id FROM dns_domains WHERE domain = 'example.com'").fetchone()[0]
        conn_dns.execute(
            """
            INSERT INTO dns_logs (timestamp, device_id, domain_id, status, query_type, client_ip)
            VALUES (?, 'dev1', ?, 'OK', 'A', '192.168.1.10'),
                   (?, 'dev1', ?, 'OK', 'A', '192.168.1.10')
            """,
            [old_100d, domain_id, recent_1d, domain_id],
        )
        commit_dns()
    finally:
        conn_dns.close()


def test_default_retention_prunes_expired_and_preserves_recent_and_active():
    _seed_old_and_recent_data()

    deleted = run_retention_prune()
    # 100d-old raw telemetry/DNS rows are older than hourly retention too, so they skip rollup
    assert deleted == {
        "scans": 1,
        "scan_results": 1,
        "device_traffic_history": 1,
        "device_traffic_hourly": 0,
        "device_status_history": 1,
        "device_upstream_history": 0,
        "wifi_signal_history": 1,
        "wifi_signal_hourly": 0,
        "notifications": 1,
        "dns_logs": 1,
        "dns_device_hourly": 0,
        "dns_domains": 0,
        "service_monitor_history": 0,
        "wan_speedtests": 0,
    }

    conn = get_connection()
    try:
        scan_ids = {r[0] for r in conn.execute("SELECT id FROM scans").fetchall()}
        assert scan_ids == {"scan-running", "scan-recent"}
        sr_ids = {r[0] for r in conn.execute("SELECT id FROM scan_results").fetchall()}
        assert sr_ids == {"sr-running", "sr-recent"}
        assert conn.execute("SELECT COUNT(*) FROM device_traffic_history").fetchone()[0] == 1
        # 45d status row preserved under 90d default; 100d row pruned
        assert conn.execute("SELECT COUNT(*) FROM device_status_history").fetchone()[0] == 2
        assert conn.execute("SELECT COUNT(*) FROM wifi_signal_history").fetchone()[0] == 1
        assert conn.execute("SELECT COUNT(*) FROM notifications").fetchone()[0] == 1
    finally:
        conn.close()

    conn_dns = get_dns_connection()
    try:
        assert conn_dns.execute("SELECT COUNT(*) FROM dns_logs").fetchone()[0] == 1
    finally:
        conn_dns.close()


def test_zero_retention_disables_pruning_per_category(client, auth_header):
    _seed_old_and_recent_data()

    # Disable scans + dns + status history pruning, keep telemetry + notifications enabled
    res = client.post(
        "/api/v1/config/",
        json={
            "retention_scans_days": 0,
            "retention_status_history_days": 0,
            "retention_history_days": 30,
            "retention_dns_days": 0,
            "retention_notifications_days": 30,
        },
        headers=auth_header,
    )
    assert res.status_code == 200

    prune_res = client.post("/api/v1/system/prune", headers=auth_header)
    assert prune_res.status_code == 202
    assert prune_res.json()["status"] == "started"

    import time
    body = None
    for _ in range(100):
        st = client.get("/api/v1/system/prune/status", headers=auth_header)
        assert st.status_code == 200
        body = st.json()
        if not body["running"]:
            break
        time.sleep(0.05)

    assert body is not None and not body["running"]
    assert body["error"] is None
    assert body["percent"] == 100
    assert body["deleted"]["scans"] == 0
    assert body["deleted"]["scan_results"] == 0
    assert body["deleted"]["dns_logs"] == 0
    assert body["deleted"]["device_status_history"] == 0
    assert body["deleted"]["device_traffic_history"] == 1
    assert body["deleted"]["device_traffic_hourly"] == 0
    assert body["deleted"]["wifi_signal_history"] == 1
    assert body["deleted"]["wifi_signal_hourly"] == 0
    assert body["deleted"]["notifications"] == 1
    assert body["total_deleted"] == 3


def test_batched_prune_multi_day_progress_callback(test_db):
    from datetime import timedelta
    from app.core.date_utils import now as utc_now
    from app.core.db import commit, get_connection
    from app.core.dns_db import commit_dns, get_dns_connection

    now = utc_now()
    conn = get_connection()
    try:
        for idx, days_ago in enumerate((40, 35, 32), start=1):
            conn.execute(
                "INSERT INTO device_traffic_history (id, device_id, timestamp, rx_bytes, tx_bytes, down_rate, up_rate) VALUES (?, ?, ?, 100, 50, 1.0, 0.5)",
                [f"th-batch-{idx}", "dev-batch", now - timedelta(days=days_ago)],
            )
        commit()
    finally:
        conn.close()

    conn_dns = get_dns_connection()
    try:
        conn_dns.execute("INSERT INTO dns_domains (domain) VALUES ('batch.example')")
        dom_id = conn_dns.execute("SELECT id FROM dns_domains WHERE domain = 'batch.example'").fetchone()[0]
        for days_ago in (25, 20, 15):
            conn_dns.execute(
                "INSERT INTO dns_logs (timestamp, device_id, domain_id, status, query_type, client_ip, response_time, is_blocked) VALUES (?, 'dev-batch', ?, 'OK', 'A', '10.0.0.1', 5, FALSE)",
                [now - timedelta(days=days_ago), dom_id],
            )
        commit_dns()
    finally:
        conn_dns.close()

    progress_events = []
    deleted = run_retention_prune(on_progress=lambda tbl, cnt: progress_events.append((tbl, cnt)))

    assert deleted["device_traffic_history"] == 3
    assert deleted["dns_logs"] == 3
    assert deleted["dns_domains"] == 1
    # Multi-day rows should be pruned across multiple daily batches
    traffic_batches = [c for t, c in progress_events if t == "device_traffic_history"]
    dns_batches = [c for t, c in progress_events if t == "dns_logs"]
    assert len(traffic_batches) == 3
    assert len(dns_batches) == 3


def test_prune_endpoint_requires_auth(client):
    res = client.post("/api/v1/system/prune")
    assert res.status_code == 401


def test_periodic_checkpoint_handles_main_and_dns(test_db):
    from app.main import _checkpoint_databases

    dns_path = test_db.parent / "dns_logs.duckdb"
    assert not dns_path.exists()

    # Should checkpoint main DB without creating dns_logs.duckdb
    _checkpoint_databases()
    assert not dns_path.exists()

    # Once DNS DB exists, checkpointing flushes its WAL cleanly
    conn_dns = get_dns_connection()
    try:
        conn_dns.execute("INSERT INTO dns_domains (domain) VALUES ('ckpt.example')")
        commit_dns()
    finally:
        conn_dns.close()

    _checkpoint_databases()
    wal = test_db.parent / "dns_logs.duckdb.wal"
    assert not wal.exists() or wal.stat().st_size == 0


def test_compact_endpoint_requires_auth(client):
    res = client.post("/api/v1/system/compact")
    assert res.status_code == 401


def test_compact_reclaims_and_preserves_data_and_threads(client, auth_header, test_db):
    _seed_old_and_recent_data()
    run_retention_prune()

    res = client.post("/api/v1/system/compact", headers=auth_header)
    assert res.status_code == 202
    assert res.json()["status"] == "started"

    import time
    body = None
    for _ in range(200):
        st = client.get("/api/v1/system/compact/status", headers=auth_header)
        assert st.status_code == 200
        body = st.json()
        if not body["running"]:
            break
        time.sleep(0.05)

    assert body is not None and not body["running"]
    assert body["error"] is None
    assert body["percent"] == 100
    assert body["main"]["before_bytes"] > 0
    assert body["main"]["after_bytes"] > 0
    assert body["dns"]["before_bytes"] > 0
    assert body["dns"]["after_bytes"] > 0

    # Verify data, sequences, and DUCKDB_THREADS=1 still intact after reopen
    conn = get_connection()
    try:
        threads = conn.execute("SELECT current_setting('threads')").fetchone()[0]
        assert int(threads) == 1
        assert conn.execute("SELECT COUNT(*) FROM scans").fetchone()[0] == 2
        assert conn.execute("SELECT COUNT(*) FROM notifications").fetchone()[0] == 1
    finally:
        conn.close()

    conn_dns = get_dns_connection()
    try:
        dns_threads = conn_dns.execute("SELECT current_setting('threads')").fetchone()[0]
        assert int(dns_threads) == 1
        assert conn_dns.execute("SELECT COUNT(*) FROM dns_logs").fetchone()[0] == 1
        # Sequence should still work for new inserts after COPY FROM DATABASE
        conn_dns.execute("INSERT INTO dns_domains (domain) VALUES ('after-compact.example')")
        commit_dns()
        assert conn_dns.execute("SELECT COUNT(*) FROM dns_domains").fetchone()[0] == 2
    finally:
        conn_dns.close()


def test_hourly_rollup_preserves_totals_and_feeds_analytics(client, auth_header):
    now = utc_now()
    # Two samples in the same hour 15 days ago (> 7d raw window, < 30d hourly window)
    # Keep both within :00-:29 so they remain in the same hour even in half-hour TZ offsets
    bucket_15d = (now - timedelta(days=15)).replace(minute=0, second=0, microsecond=0)
    t1 = bucket_15d + timedelta(minutes=5)
    t2 = bucket_15d + timedelta(minutes=20)
    recent = now - timedelta(hours=2)

    conn = get_connection()
    try:
        conn.execute(
            """
            INSERT INTO device_traffic_history (id, device_id, timestamp, rx_bytes, tx_bytes, down_rate, up_rate)
            VALUES
                ('tr-1', 'dev1', ?, 1000, 500, 300, 100),
                ('tr-2', 'dev1', ?, 1500, 700, 500, 200),
                ('tr-3', 'dev1', ?, 2000, 900, 400, 150)
            """,
            [t1, t2, recent],
        )
        conn.execute(
            """
            INSERT INTO wifi_signal_history (id, device_id, rssi, band, mesh_node, source, timestamp)
            VALUES
                ('wf-1', 'dev1', -70, '5GHz', 'node-a', 'deco', ?),
                ('wf-2', 'dev1', -60, '5GHz', 'node-a', 'deco', ?),
                ('wf-3', 'dev1', -55, '5GHz', 'node-a', 'deco', ?)
            """,
            [t1, t2, recent],
        )
        commit()
    finally:
        conn.close()

    conn_dns = get_dns_connection()
    try:
        conn_dns.execute("INSERT INTO dns_domains (domain) VALUES ('rollup.example')")
        domain_id = conn_dns.execute("SELECT id FROM dns_domains WHERE domain = 'rollup.example'").fetchone()[0]
        conn_dns.execute(
            """
            INSERT INTO dns_logs (timestamp, device_id, domain_id, status, query_type, client_ip, response_time, is_blocked)
            VALUES
                (?, 'dev1', ?, 'OK', 'A', '192.168.1.10', 20, FALSE),
                (?, 'dev1', ?, 'Blocked', 'A', '192.168.1.10', 10, TRUE),
                (?, 'dev1', ?, 'OK', 'A', '192.168.1.10', 30, FALSE)
            """,
            [t1, domain_id, t2, domain_id, recent, domain_id],
        )
        commit_dns()
    finally:
        conn_dns.close()

    deleted = run_retention_prune()
    assert deleted["device_traffic_history"] == 2
    assert deleted["device_traffic_hourly"] == 0
    assert deleted["wifi_signal_history"] == 2
    assert deleted["wifi_signal_hourly"] == 0
    assert deleted["dns_logs"] == 2
    assert deleted["dns_device_hourly"] == 0

    # Verify hourly rollup rows
    conn = get_connection()
    try:
        tr_row = conn.execute(
            "SELECT down_rate, up_rate, samples FROM device_traffic_hourly WHERE device_id = 'dev1'"
        ).fetchone()
        assert tr_row == (800, 300, 2)

        wf_row = conn.execute(
            "SELECT min_rssi, avg_rssi, max_rssi, samples FROM wifi_signal_hourly WHERE device_id = 'dev1'"
        ).fetchone()
        assert wf_row == (-70, -65.0, -60, 2)
    finally:
        conn.close()

    # Verify analytics endpoints combine hourly + recent raw seamlessly (no double count)
    t_res = client.get("/api/v1/analytics/traffic?range=30d", headers=auth_header)
    assert t_res.status_code == 200
    assert t_res.json()["totals"]["download"] == 1200  # 800 hourly + 400 recent
    assert t_res.json()["totals"]["upload"] == 450     # 300 hourly + 150 recent

    d_res = client.get("/api/v1/analytics/dns/stats?range=30d", headers=auth_header)
    assert d_res.status_code == 200
    assert d_res.json()["total_queries"] == 3
    assert d_res.json()["blocked_queries"] == 1
    assert d_res.json()["avg_response_time"] == 20.0


def test_seconds_until_next_midnight():
    from datetime import datetime
    from app.services.maintenance import seconds_until_next_midnight

    assert seconds_until_next_midnight(datetime(2026, 12, 19, 23, 30, 0)) == 1800.0
    assert seconds_until_next_midnight(datetime(2026, 12, 19, 0, 0, 0)) == 86400.0


def test_nightly_maintenance_sequence_skip_conditions_and_orphan_domains(monkeypatch):
    from app.services.maintenance import scheduler as sched_mod

    events = []
    monkeypatch.setattr(
        sched_mod,
        "log_task_event",
        lambda *args, **kwargs: events.append(kwargs.get("event_type") or (args[1] if len(args) > 1 else None)),
    )

    # 1. Quiet night (0 rows pruned) -> skip compaction to avoid SD wear
    res_quiet = sched_mod.run_nightly_maintenance()
    assert res_quiet["compact_skipped"] is True
    assert res_quiet["skip_reason"] == "no_rows_pruned"
    assert events == ["retention_prune", "db_compact_skipped"]

    # 2. Expired rows exist + no running scan -> prune then compact in sequence
    events.clear()
    old_100d = utc_now() - timedelta(days=100)
    conn_dns = get_dns_connection()
    try:
        conn_dns.execute("INSERT INTO dns_domains (domain) VALUES ('orphan.example')")
        orphan_id = conn_dns.execute("SELECT id FROM dns_domains WHERE domain = 'orphan.example'").fetchone()[0]
        conn_dns.execute(
            "INSERT INTO dns_logs (timestamp, device_id, domain_id, status, query_type, client_ip) VALUES (?, 'dev1', ?, 'OK', 'A', '192.168.1.10')",
            [old_100d, orphan_id],
        )
        commit_dns()
    finally:
        conn_dns.close()

    res = sched_mod.run_nightly_maintenance()
    assert res["prune"]["dns_logs"] == 1
    assert res["prune"]["dns_domains"] == 1  # Orphan domain cleaned up
    assert res["compact_skipped"] is False
    # Selective compaction: only DNS had deleted rows, so main DB was not rewritten
    assert res["compact"]["main"] is None
    assert res["compact"]["dns"]["after_bytes"] > 0
    assert events == ["retention_prune", "db_compact"]

    # 3. Expired rows exist + running scan -> prune runs, compact skipped with warning
    events.clear()
    conn = get_connection()
    try:
        conn.execute(
            "INSERT INTO scans (id, target, scan_type, status) VALUES ('active-1', '192.168.1.0/24', 'ping', 'running')"
        )
        conn.execute(
            "INSERT INTO notifications (id, type, message, level, created_at) VALUES ('old-n', 'system', 'old', 'INFO', ?)",
            [old_100d],
        )
        commit()
    finally:
        conn.close()

    res2 = sched_mod.run_nightly_maintenance()
    assert res2["compact_skipped"] is True
    assert res2["skip_reason"] == "scan_running"
    assert res2["compact"] is None
    assert events == ["retention_prune", "db_compact_skipped"]


def test_storage_endpoint_and_low_disk_guard(client, auth_header, monkeypatch):
    # Auth check
    assert client.get("/api/v1/system/storage").status_code == 401

    res = client.get("/api/v1/system/storage", headers=auth_header)
    assert res.status_code == 200
    body = res.json()
    assert body["main_bytes"] > 0
    assert body["dns_bytes"] == 0
    assert body["free_bytes"] > 0

    # Simulate low disk space -> POST /system/compact returns 507 without modifying DB
    from collections import namedtuple
    from app.services.maintenance import compaction as compaction_mod

    Usage = namedtuple("usage", ["total", "used", "free"])
    monkeypatch.setattr(compaction_mod.shutil, "disk_usage", lambda _p: Usage(1000, 999, 1))

    compact_res = client.post("/api/v1/system/compact", headers=auth_header)
    assert compact_res.status_code == 507
    assert "Insufficient free disk space" in compact_res.json()["detail"]


def test_concurrent_manual_maintenance_returns_409(client, auth_header):
    import threading
    from app.services.maintenance import maintenance_lock

    acquired = threading.Event()
    release = threading.Event()

    def _hold_lock():
        with maintenance_lock:
            acquired.set()
            release.wait(timeout=5)

    t = threading.Thread(target=_hold_lock)
    t.start()
    assert acquired.wait(timeout=2)
    try:
        assert client.post("/api/v1/system/prune", headers=auth_header).status_code == 409
        assert client.post("/api/v1/system/compact", headers=auth_header).status_code == 409
    finally:
        release.set()
        t.join(timeout=2)
