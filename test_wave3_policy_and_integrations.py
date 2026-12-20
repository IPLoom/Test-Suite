import json
import uuid
from datetime import datetime, timedelta, timezone
from unittest.mock import MagicMock, patch

import pytest

from app.core.db import commit, get_connection
from app.core.dns_db import commit_dns, get_dns_connection
from app.core.date_utils import now as utc_now
import app.services.classification as classification_mod
from app.services.classification import classify_device
from app.services.internet_quotas import check_and_apply_quotas
from app.services.internet_schedules import is_schedule_active
from app.services.policy import update_policy_flags


@pytest.mark.asyncio
async def test_manual_block_clears_stale_manual_unblock():
    dev_id = str(uuid.uuid4())
    conn = get_connection()
    try:
        conn.execute(
            "INSERT INTO devices (id, ip, mac, name, display_name, status, is_manual_unblock, is_blocked) VALUES (?, '192.168.70.1', 'aa:bb:cc:dd:ee:70', 'dev70', 'Dev70', 'online', TRUE, FALSE)",
            [dev_id],
        )
        conn.execute(
            "INSERT OR REPLACE INTO integrations (name, config) VALUES ('openwrt', ?)",
            [json.dumps({"url": "http://192.168.70.254", "username": "root", "password": "pw", "enabled": True})],
        )
        commit(conn)
    finally:
        conn.close()

    with patch("app.services.policy.OpenWRTClient") as mock_cls:
        mock_client = MagicMock()
        mock_cls.return_value = mock_client
        ok = await update_policy_flags(dev_id, {"is_manual_block": True})
        assert ok is True
        mock_client.block_device.assert_called_once_with("aa:bb:cc:dd:ee:70")

    conn = get_connection()
    try:
        row = conn.execute(
            "SELECT is_manual_block, is_manual_unblock, is_blocked FROM devices WHERE id = ?", [dev_id]
        ).fetchone()
        assert row == (True, False, True)
    finally:
        conn.close()


@pytest.mark.asyncio
async def test_quota_handles_nulls_and_unblocks_on_limit_increase():
    dev_id = str(uuid.uuid4())
    q_id = str(uuid.uuid4())
    conn = get_connection()
    try:
        conn.execute(
            "INSERT INTO devices (id, ip, mac, name, display_name, status, is_quota_exceeded, is_blocked) VALUES (?, '192.168.70.2', 'aa:bb:cc:dd:ee:71', 'dev71', 'Dev71', 'online', TRUE, TRUE)",
            [dev_id],
        )
        conn.execute(
            "INSERT INTO device_quotas (id, device_id, limit_bytes, period_hours, current_usage, last_reset_at, is_exceeded, enabled) VALUES (?, ?, 5000, 24, 1000, NULL, TRUE, TRUE)",
            [q_id, dev_id],
        )
        conn.execute(
            "INSERT OR REPLACE INTO integrations (name, config) VALUES ('openwrt', ?)",
            [json.dumps({"url": "http://192.168.70.254", "username": "root", "password": "pw", "enabled": True})],
        )
        commit(conn)
    finally:
        conn.close()

    with patch("app.services.policy.OpenWRTClient") as mock_cls:
        mock_client = MagicMock()
        mock_cls.return_value = mock_client
        await check_and_apply_quotas()
        mock_client.unblock_device.assert_called_once_with("aa:bb:cc:dd:ee:71")

    conn = get_connection()
    try:
        is_exc = conn.execute("SELECT is_exceeded FROM device_quotas WHERE id = ?", [q_id]).fetchone()[0]
        is_blk = conn.execute("SELECT is_blocked FROM devices WHERE id = ?", [dev_id]).fetchone()[0]
        assert is_exc is False
        assert is_blk is False
    finally:
        conn.close()


def test_schedule_24h_equal_start_end_is_active():
    now = datetime(2026, 12, 20, 14, 30)  # Sunday = weekday 6
    assert is_schedule_active("00:00", "00:00", "6", now) is True
    assert is_schedule_active("00:00", "00:00", "0,1,2", now) is False


def test_builtin_classification_rule_cannot_be_updated(client, auth_header):
    res = client.get("/api/v1/classification/", headers=auth_header)
    assert res.status_code == 200
    builtin = next((r for r in res.json() if r["is_builtin"]), None)
    assert builtin is not None

    upd = client.put(
        f"/api/v1/classification/{builtin['id']}",
        headers=auth_header,
        json={"name": "Hijacked Builtin"},
    )
    assert upd.status_code == 403


def test_classification_multi_criteria_uses_and_logic_and_handles_bad_regex():
    rule_id = str(uuid.uuid4())
    bad_id = str(uuid.uuid4())
    conn = get_connection()
    try:
        conn.execute(
            "INSERT INTO classification_rules (id, name, pattern_hostname, pattern_vendor, ports, device_type, icon, priority, is_builtin) VALUES (?, 'BadRegex', '[unclosed', NULL, '[]', 'Bad', 'cpu', 999, FALSE)",
            [bad_id],
        )
        conn.execute(
            "INSERT INTO classification_rules (id, name, pattern_hostname, pattern_vendor, ports, device_type, icon, priority, is_builtin) VALUES (?, 'StrictAnd', 'mybox', 'acme', '[22]', 'CustomBox', 'server', 998, FALSE)",
            [rule_id],
        )
        commit(conn)
    finally:
        conn.close()

    classification_mod._RULES_CACHE = []
    classification_mod._LAST_CACHE_UPDATE = 0
    # Only hostname matches -> must NOT match StrictAnd (AND logic)
    partial = classify_device("mybox-01", "othervendor", [22])
    assert partial["type"] != "CustomBox"

    # All 3 criteria match -> MUST match StrictAnd
    full = classify_device("mybox-01", "Acme Corp", [22])
    assert full["type"] == "CustomBox"


def test_verify_unmasks_saved_credentials_for_deco_openwrt_tailscale(client, auth_header):
    conn = get_connection()
    try:
        conn.execute(
            "INSERT OR REPLACE INTO integrations (name, config) VALUES ('deco', ?)",
            [json.dumps({"host": "192.168.68.1", "password": "real-deco-password", "enabled": True})],
        )
        conn.execute(
            "INSERT OR REPLACE INTO integrations (name, config) VALUES ('openwrt', ?)",
            [json.dumps({"url": "http://192.168.1.1", "username": "root", "password": "real-ow-password", "enabled": True})],
        )
        conn.execute(
            "INSERT OR REPLACE INTO integrations (name, config) VALUES ('tailscale', ?)",
            [json.dumps({"api_key": "tskey-real-secret", "tailnet": "-", "enabled": True})],
        )
        commit(conn)
    finally:
        conn.close()

    with patch("app.routers.integrations.deco.DecoClient") as mock_deco:
        r = client.post(
            "/api/v1/integrations/deco/verify",
            headers=auth_header,
            json={"host": "192.168.68.1", "password": "*****"},
        )
        assert r.status_code == 200
        mock_deco.assert_called_once_with("192.168.68.1", "real-deco-password")

    with patch("app.routers.integrations.openwrt.OpenWRTClient") as mock_ow:
        r = client.post(
            "/api/v1/integrations/openwrt/verify",
            headers=auth_header,
            json={"url": "http://192.168.1.1", "username": "root", "password": "*****"},
        )
        assert r.status_code == 200
        mock_ow.assert_called_once_with("http://192.168.1.1", "root", "real-ow-password")

    with patch("app.routers.integrations.tailscale.TailscaleClient") as mock_ts:
        r = client.post(
            "/api/v1/integrations/tailscale/verify",
            headers=auth_header,
            json={"api_key": "******", "tailnet": "-"},
        )
        assert r.status_code == 200
        mock_ts.assert_called_once_with("tskey-real-secret", "-")


def test_analytics_summary_includes_hourly_rollups(client, auth_header):
    dev_id = str(uuid.uuid4())
    recent_hour = (utc_now() - timedelta(hours=2)).replace(minute=0, second=0, microsecond=0, tzinfo=None)

    conn = get_connection()
    try:
        conn.execute(
            "INSERT INTO devices (id, ip, mac, name, display_name, status) VALUES (?, '192.168.70.9', 'aa:bb:cc:dd:ee:79', 'sumdev', 'SumDev', 'online')",
            [dev_id],
        )
        conn.execute(
            "INSERT INTO device_traffic_hourly (hour, device_id, rx_bytes, tx_bytes, down_rate, up_rate, samples) VALUES (?, ?, 1000, 500, 1234.0, 567.0, 5)",
            [recent_hour, dev_id],
        )
        commit(conn)
    finally:
        conn.close()

    conn_dns = get_dns_connection()
    try:
        conn_dns.execute(
            "INSERT INTO dns_device_hourly (hour, device_id, total_queries, blocked_queries, avg_response_ms) VALUES (?, ?, 42, 7, 15.0)",
            [recent_hour, dev_id],
        )
        commit_dns(conn_dns)
    finally:
        conn_dns.close()

    res = client.get("/api/v1/analytics/summary", headers=auth_header)
    assert res.status_code == 200
    body = res.json()
    assert body["traffic"]["download"] >= 1234.0
    assert body["traffic"]["upload"] >= 567.0
    assert body["dns"]["total"] >= 42
    assert body["dns"]["blocked"] >= 7
    assert body["dns"]["top_client"] == "SumDev"
