import json
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

from app.core.db import commit, get_connection, init_db
from app.core.date_utils import now as utc_now

REPO_ROOT = Path(__file__).resolve().parent.parent / "IPLoom-Home-Network-Management-System"


def test_init_db_does_not_corrupt_plain_hostnames():
    dev_id = str(uuid.uuid4())
    conn = get_connection()
    try:
        conn.execute(
            "INSERT INTO devices (id, ip, mac, name, display_name, status) VALUES (?, '192.168.1.201', 'aa:bb:cc:dd:ee:01', 'dGVzdA', 'MTIz', 'online')",
            [dev_id],
        )
        commit()
    finally:
        conn.close()

    init_db()

    conn = get_connection()
    try:
        row = conn.execute("SELECT name, display_name FROM devices WHERE id = ?", [dev_id]).fetchone()
        assert row == ("dGVzdA", "MTIz")
    finally:
        conn.close()


def test_mqtt_disable_flag_respected_and_connect_failure_clears_client():
    from app.services.mqtt import MQTTManager

    conn = get_connection()
    try:
        conn.execute("INSERT OR REPLACE INTO config (key, value, updated_at) VALUES ('mqtt_enabled', 'false', now())")
        commit()
    finally:
        conn.close()

    mgr = MQTTManager()
    cfg = mgr.get_config()
    assert cfg.get("mqtt_enabled") == "false"

    with patch("app.services.mqtt.get_mqtt_client") as mock_get_client:
        mgr._connect_persistent()
        mock_get_client.assert_not_called()

    # Now enable MQTT and simulate connect() failure: _client must reset to None
    conn = get_connection()
    try:
        conn.execute("INSERT OR REPLACE INTO config (key, value, updated_at) VALUES ('mqtt_enabled', 'true', now())")
        commit()
    finally:
        conn.close()

    fake_client = MagicMock()
    fake_client.connect.side_effect = OSError("Connection refused")
    with patch("app.services.mqtt.get_mqtt_client", return_value=fake_client):
        mgr._connect_persistent()
        assert mgr._client is None


@pytest.mark.asyncio
async def test_batch_upsert_does_not_spam_zero_new_devices():
    from app.services.devices import batch_upsert_devices

    mac = "aa:bb:cc:dd:ee:77"
    dev_id = str(uuid.uuid4())
    conn = get_connection()
    try:
        conn.execute(
            "INSERT INTO devices (id, ip, mac, name, display_name, status) VALUES (?, '192.168.1.202', ?, 'existing', 'Existing', 'online')",
            [dev_id, mac],
        )
        commit()
    finally:
        conn.close()

    with patch("app.services.devices.log_task_event") as mock_log:
        await batch_upsert_devices([{"ip": "192.168.1.202", "mac": mac, "hostname": "existing"}])
        for call in mock_log.call_args_list:
            assert "Discovered 0 new devices" not in str(call)


def test_adguard_and_openwrt_workers_respect_enabled_false():
    from app.services.workers.integrations.adguard_worker import check_adguard_schedule
    from app.services.workers.integrations.openwrt_worker import check_openwrt_schedule

    conn = get_connection()
    try:
        conn.execute(
            "INSERT OR REPLACE INTO integrations (name, config) VALUES ('adguard', ?)",
            [json.dumps({"url": "http://192.168.1.2", "username": "admin", "enabled": False, "interval": 1})],
        )
        conn.execute(
            "INSERT OR REPLACE INTO integrations (name, config) VALUES ('openwrt', ?)",
            [json.dumps({"url": "http://192.168.1.1", "username": "root", "enabled": False, "interval": 1})],
        )
        commit()

        ag_due, _ = check_adguard_schedule(conn, utc_now(), set())
        ow_due, _ = check_openwrt_schedule(conn, utc_now(), set())
        assert ag_due is False
        assert ow_due is False
    finally:
        conn.close()


def test_adguard_rule_deletion_exact_domain_match(client, auth_header):
    conn = get_connection()
    try:
        conn.execute(
            "INSERT OR REPLACE INTO integrations (name, config) VALUES ('adguard', ?)",
            [json.dumps({"url": "http://192.168.1.2", "username": "admin", "password": "pw", "enabled": True})],
        )
        commit()
    finally:
        conn.close()

    existing_rules = ["||ad.com^", "@@||ad.com^", "||bad.com^", "||myad.com^", "||ad.com.au^"]
    saved_rules = []

    with patch("app.routers.integrations.adguard.AdguardClient") as mock_cls:
        inst = mock_cls.return_value
        inst.get_custom_rules.return_value = list(existing_rules)
        inst.set_custom_rules.side_effect = lambda r: saved_rules.extend(r)

        res = client.post(
            "/api/v1/integrations/adguard/rules",
            headers=auth_header,
            json={"domain": "ad.com", "action": "remove"},
        )
        assert res.status_code == 200, res.text
        assert saved_rules == ["||bad.com^", "||myad.com^", "||ad.com.au^"]


def test_openwrt_wireless_band_classification_and_uci_reorder():
    from app.services.integrations.openwrt import OpenWRTClient

    ow = OpenWRTClient("http://192.168.1.1", "root", "pass")

    fake_wireless = {
        "phy0-ap0": {"frequency": 2457, "ssid": "Home24", "associations": [{"mac": "aa:bb:cc:dd:ee:10", "signal": -55}]},
        "phy1-ap0": {"frequency": 5180, "ssid": "Home5", "associations": [{"mac": "aa:bb:cc:dd:ee:11", "signal": -60}]},
        "phy2-ap0": {"frequency": 6115, "ssid": "Home6", "associations": [{"mac": "aa:bb:cc:dd:ee:12", "signal": -65}]},
    }
    with patch.object(ow, "_call", return_value=fake_wireless):
        assocs = ow.get_wireless_devices()
        assert assocs["aa:bb:cc:dd:ee:10"]["band"] == "2.4GHz"
        assert assocs["aa:bb:cc:dd:ee:11"]["band"] == "5GHz"
        assert assocs["aa:bb:cc:dd:ee:12"]["band"] == "6GHz"

    with patch.object(ow, "_call", return_value={}) as mock_call, patch.object(ow, "get_dhcp_leases", return_value=[]):
        ow.block_device("aa:bb:cc:dd:ee:10")
        exec_calls = [c for c in mock_call.call_args_list if c.args[:2] == ("file", "exec")]
        uci_params = [c.args[2]["params"] for c in exec_calls if c.args[2].get("command") == "/sbin/uci"]
        assert any(p[0] == "reorder" for p in uci_params)
        assert not any(p[0] == "insert" for p in uci_params)


def test_deco_none_password_does_not_raise_attribute_error():
    from app.services.integrations.deco import DecoClient

    client = DecoClient("192.168.1.1", password=None)
    assert client.password == ""


def test_tailscale_marks_stale_nodes_offline():
    from app.services.integrations.tailscale import TailscaleClient

    now_utc = datetime.now(timezone.utc)
    recent_ts = (now_utc - timedelta(seconds=30)).isoformat()
    stale_ts = (now_utc - timedelta(hours=2)).isoformat()

    fake_devices = [
        {"nodeId": "node-online", "addresses": ["100.64.0.1"], "hostname": "ts-online", "os": "linux", "lastSeen": recent_ts},
        {"nodeId": "node-offline", "addresses": ["100.64.0.2"], "hostname": "ts-offline", "os": "linux", "lastSeen": stale_ts},
    ]

    ts = TailscaleClient("tskey-fake", "-")
    with patch.object(ts, "get_devices", return_value=fake_devices):
        ts.sync()

    conn = get_connection()
    try:
        rows = dict(
            conn.execute(
                "SELECT node_id, status FROM vpn_nodes WHERE node_id IN ('node-online', 'node-offline')"
            ).fetchall()
        )
        assert rows["node-online"] == "online"
        assert rows["node-offline"] == "offline"
    finally:
        conn.close()


def test_notifications_pruner_not_started_at_import_time():
    src = (REPO_ROOT / "backend" / "app" / "routers" / "notifications.py").read_text(encoding="utf-8")
    assert "asyncio.get_event_loop()" not in src


def test_integration_verify_substitutes_masked_password(client, auth_header):
    conn = get_connection()
    try:
        conn.execute(
            "INSERT OR REPLACE INTO integrations (name, config) VALUES ('adguard', ?)",
            [json.dumps({"url": "http://192.168.1.2", "username": "admin", "password": "real-ag-password", "enabled": True})],
        )
        conn.execute(
            "INSERT OR REPLACE INTO integrations (name, config) VALUES ('deco', ?)",
            [json.dumps({"host": "192.168.1.1", "password": "real-deco-password", "enabled": True})],
        )
        conn.execute(
            "INSERT OR REPLACE INTO integrations (name, config) VALUES ('openwrt', ?)",
            [json.dumps({"url": "http://192.168.1.1", "username": "root", "password": "real-ow-password", "enabled": True})],
        )
        commit()
    finally:
        conn.close()

    with patch("app.routers.integrations.adguard.AdguardClient") as mock_ag:
        res = client.post(
            "/api/v1/integrations/adguard/verify",
            headers=auth_header,
            json={"url": "http://192.168.1.2", "username": "admin", "password": "******"},
        )
        assert res.status_code == 200, res.text
        assert mock_ag.call_args.args[2] == "real-ag-password"

    with patch("app.routers.integrations.deco.DecoClient") as mock_deco:
        res = client.post(
            "/api/v1/integrations/deco/verify",
            headers=auth_header,
            json={"host": "192.168.1.1", "password": "******"},
        )
        assert res.status_code == 200, res.text
        assert mock_deco.call_args.args[1] == "real-deco-password"

    with patch("app.routers.integrations.openwrt.OpenWRTClient") as mock_ow:
        res = client.post(
            "/api/v1/integrations/openwrt/verify",
            headers=auth_header,
            json={"url": "http://192.168.1.1", "username": "root", "password": "******"},
        )
        assert res.status_code == 200, res.text
        assert mock_ow.call_args.args[2] == "real-ow-password"
