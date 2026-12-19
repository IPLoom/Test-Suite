import json
from unittest.mock import patch, MagicMock
import pytest
from starlette.websockets import WebSocketDisconnect

from app.core.db import get_connection, commit
from app.services.policy import update_policy_flags


# 1x1 valid PNG bytes
_TINY_PNG = (
    b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR\x00\x00\x00\x01\x00\x00\x00\x01"
    b"\x08\x06\x00\x00\x00\x1f\x15\xc4\x89\x00\x00\x00\nIDATx\x9cc\x00\x01"
    b"\x00\x00\x05\x00\x01\r\n-\xb4\x00\x00\x00\x00IEND\xaeB`\x82"
)


def _seed_device(device_id="dev-gap-1", mac="AA:BB:CC:DD:EE:01", ip="192.168.1.50"):
    conn = get_connection()
    try:
        conn.execute(
            """
            INSERT INTO devices (id, mac, ip, name, display_name, status, is_trusted, first_seen, last_seen)
            VALUES (?, ?, ?, 'test-host', 'Test Device', 'online', false, now(), now())
            """,
            [device_id, mac, ip],
        )
        commit()
    finally:
        conn.close()
    return device_id, mac, ip


# --- WebSocket Auth Parity (P0) ---

def test_ws_notifications_rejects_missing_invalid_and_inactive_user(client, auth_header):
    token = auth_header["Authorization"].split(" ", 1)[1]

    # Missing token -> closed with 1008
    with pytest.raises(WebSocketDisconnect) as exc_info:
        with client.websocket_connect("/api/v1/notifications/ws"):
            pass
    assert exc_info.value.code == 1008

    # Invalid token -> closed with 1008
    with pytest.raises(WebSocketDisconnect) as exc_info:
        with client.websocket_connect("/api/v1/notifications/ws?token=not-a-jwt"):
            pass
    assert exc_info.value.code == 1008

    # Valid active user -> ping/pong succeeds
    with client.websocket_connect(f"/api/v1/notifications/ws?token={token}") as ws:
        ws.send_text("ping")
        assert ws.receive_text() == "pong"

    # Deactivate user -> must now be rejected with 1008
    conn = get_connection()
    try:
        conn.execute("UPDATE users SET is_active = false WHERE username = 'testadmin'")
        commit()
    finally:
        conn.close()

    with pytest.raises(WebSocketDisconnect) as exc_info:
        with client.websocket_connect(f"/api/v1/notifications/ws?token={token}"):
            pass
    assert exc_info.value.code == 1008


def test_ws_ssh_rejects_missing_and_inactive_user(client, auth_header):
    token = auth_header["Authorization"].split(" ", 1)[1]

    with pytest.raises(WebSocketDisconnect) as exc_info:
        with client.websocket_connect("/api/v1/ssh/ws/127.0.0.1"):
            pass
    assert exc_info.value.code == 1008

    conn = get_connection()
    try:
        conn.execute("UPDATE users SET is_active = false WHERE username = 'testadmin'")
        commit()
    finally:
        conn.close()

    with pytest.raises(WebSocketDisconnect) as exc_info:
        with client.websocket_connect(f"/api/v1/ssh/ws/127.0.0.1?token={token}"):
            pass
    assert exc_info.value.code == 1008


# --- Classification Rules CRUD ---

def test_classification_rules_crud(client, auth_header):
    r_list = client.get("/api/v1/classification/", headers=auth_header)
    assert r_list.status_code == 200
    assert isinstance(r_list.json(), list)

    payload = {
        "name": "Custom NAS Rule",
        "pattern_hostname": "synology",
        "pattern_vendor": "Synology",
        "ports": [5000, 5001],
        "device_type": "nas",
        "icon": "HardDrive",
        "priority": 50,
    }
    r_create = client.post("/api/v1/classification/", json=payload, headers=auth_header)
    assert r_create.status_code == 200
    rule_id = r_create.json()["id"]

    r_upd = client.put(
        f"/api/v1/classification/{rule_id}",
        json={"name": "Updated NAS Rule", "priority": 40},
        headers=auth_header,
    )
    assert r_upd.status_code == 200
    assert r_upd.json()["name"] == "Updated NAS Rule"

    r_del = client.delete(f"/api/v1/classification/{rule_id}", headers=auth_header)
    assert r_del.status_code == 200


# --- Internet Schedules CRUD ---

def test_internet_schedules_crud(client, auth_header):
    dev_id, _, _ = _seed_device()

    r_create = client.post(
        f"/api/v1/internet-schedules/devices/{dev_id}/schedules",
        json={
            "device_id": dev_id,
            "name": "Bedtime",
            "start_time": "22:00",
            "end_time": "06:00",
            "days": "0,1,2,3,4",
            "enabled": True,
        },
        headers=auth_header,
    )
    assert r_create.status_code == 200
    sched_id = r_create.json()["id"]

    r_list = client.get(f"/api/v1/internet-schedules/devices/{dev_id}/schedules", headers=auth_header)
    assert r_list.status_code == 200
    assert any(s["id"] == sched_id for s in r_list.json())

    r_get = client.get(f"/api/v1/internet-schedules/schedules/{sched_id}", headers=auth_header)
    assert r_get.status_code == 200

    r_patch = client.patch(
        f"/api/v1/internet-schedules/schedules/{sched_id}",
        json={"enabled": False},
        headers=auth_header,
    )
    assert r_patch.status_code == 200
    assert r_patch.json()["enabled"] is False

    r_del = client.delete(f"/api/v1/internet-schedules/schedules/{sched_id}", headers=auth_header)
    assert r_del.status_code == 200


# --- Internet Quotas Status, Reset & Delete ---

def test_internet_quotas_status_reset_delete(client, auth_header):
    dev_id, _, _ = _seed_device()

    r_set = client.post(
        f"/api/v1/internet-quotas/devices/{dev_id}",
        json={"device_id": dev_id, "limit_bytes": 1000000, "period_hours": 24, "enabled": True},
        headers=auth_header,
    )
    assert r_set.status_code == 200

    r_status = client.get(f"/api/v1/internet-quotas/devices/{dev_id}/status", headers=auth_header)
    assert r_status.status_code == 200
    assert r_status.json()["limit_bytes"] == 1000000

    r_reset = client.post(f"/api/v1/internet-quotas/devices/{dev_id}/reset", headers=auth_header)
    assert r_reset.status_code == 200

    r_del = client.delete(f"/api/v1/internet-quotas/devices/{dev_id}", headers=auth_header)
    assert r_del.status_code == 200


# --- Analytics Security Center ---

def test_analytics_security_endpoints(client, auth_header):
    _seed_device()
    for path in (
        "/api/v1/analytics/security/untrusted",
        "/api/v1/analytics/security/blocked",
        "/api/v1/analytics/security/new-devices",
        "/api/v1/analytics/security/risky-ports",
    ):
        r = client.get(path, headers=auth_header)
        assert r.status_code == 200, f"{path} failed: {r.text}"


# --- Events, Logs, Task Events, Topology, Notifications REST, System, MQTT, Assets, Auth ---

def test_events_logs_topology_notifications_system_mqtt(client, auth_header):
    dev_id, _, _ = _seed_device()

    assert client.get("/api/v1/events/", headers=auth_header).status_code == 200
    assert client.get("/api/v1/events/stats", headers=auth_header).status_code == 200
    assert client.get("/api/v1/events/count", headers=auth_header).status_code == 200
    assert client.get(f"/api/v1/events/device/{dev_id}", headers=auth_header).status_code == 200
    assert client.get(f"/api/v1/events/device/{dev_id}/count", headers=auth_header).status_code == 200
    assert client.get(f"/api/v1/events/device/{dev_id}/fidelity", headers=auth_header).status_code == 200

    assert client.get("/api/v1/logs/", headers=auth_header).status_code == 200
    assert client.delete("/api/v1/logs/", headers=auth_header).status_code == 200
    assert client.get("/api/v1/task-events/", headers=auth_header).status_code == 200
    assert client.get("/api/v1/topology/", headers=auth_header).status_code == 200

    assert client.get("/api/v1/notifications/", headers=auth_header).status_code == 200
    assert client.get("/api/v1/notifications/unread-count", headers=auth_header).status_code == 200
    assert client.post("/api/v1/notifications/mark-read", json={}, headers=auth_header).status_code == 200

    r_const = client.get("/api/v1/system/constants", headers=auth_header)
    assert r_const.status_code == 200
    assert "device_types" in r_const.json()

    assert client.get("/api/v1/mqtt/status", headers=auth_header).status_code == 200
    assert client.get(f"/api/v1/devices/{dev_id}/access-status", headers=auth_header).status_code == 200

    r_onb = client.post("/api/v1/auth/onboarding-complete", headers=auth_header)
    assert r_onb.status_code == 200
    assert client.get("/api/v1/auth/setup-status").json()["setup_completed"] is True


def test_assets_upload_list_delete(client, auth_header):
    r_up = client.post(
        "/api/v1/assets/upload",
        data={"name": "testbrand", "type": "brand"},
        files={"file": ("logo.png", _TINY_PNG, "image/png")},
        headers=auth_header,
    )
    assert r_up.status_code == 200, r_up.text
    asset_id = r_up.json()["id"]

    r_list = client.get("/api/v1/assets", headers=auth_header)
    assert r_list.status_code == 200
    assert any(a["id"] == asset_id for a in r_list.json())

    r_del = client.delete(f"/api/v1/assets/{asset_id}", headers=auth_header)
    assert r_del.status_code == 200


# --- Policy Engine Priority Resolution ---

@pytest.mark.asyncio
async def test_policy_engine_priority_manual_override_beats_schedule_and_quota():
    dev_id, mac, _ = _seed_device()

    conn = get_connection()
    try:
        conn.execute(
            "INSERT OR REPLACE INTO integrations (name, config) VALUES ('openwrt', ?)",
            [json.dumps({"url": "http://192.168.1.1", "username": "root", "password": "pw"})],
        )
        commit()
    finally:
        conn.close()

    mock_client = MagicMock()
    with patch("app.services.policy.OpenWRTClient", return_value=mock_client):
        # 1. Quota exceeded -> blocks device
        await update_policy_flags(dev_id, {"is_quota_exceeded": True})
        mock_client.block_device.assert_called_once_with(mac)

        # 2. Manual unblock override -> unblocks even though quota is still exceeded
        await update_policy_flags(dev_id, {"is_manual_unblock": True})
        mock_client.unblock_device.assert_called_once_with(mac)

        # Verify DB state reflects unblocked
        conn = get_connection()
        try:
            is_blocked = conn.execute("SELECT is_blocked FROM devices WHERE id = ?", [dev_id]).fetchone()[0]
        finally:
            conn.close()
        assert bool(is_blocked) is False


# --- DNS Analytics, Device PUT/Onboard, and Integration Data Endpoints ---

def test_analytics_dns_endpoints(client, auth_header):
    dev_id, _, _ = _seed_device()
    for path in (
        "/api/v1/analytics/dns/stats",
        "/api/v1/analytics/dns/traffic",
        "/api/v1/analytics/dns/top-domains",
        "/api/v1/analytics/dns/top-clients",
        "/api/v1/analytics/dns/query-types",
        "/api/v1/analytics/dns/risky-devices",
        "/api/v1/analytics/dns/logs",
        f"/api/v1/analytics/dns/stats/{dev_id}",
        f"/api/v1/analytics/dns/logs/{dev_id}",
        f"/api/v1/analytics/dns/logs/{dev_id}/count",
    ):
        r = client.get(path, headers=auth_header)
        assert r.status_code == 200, f"{path} failed: {r.text}"


def test_device_put_and_onboard_happy_path(client, auth_header):
    dev_id, _, _ = _seed_device()

    r_put = client.put(
        f"/api/v1/devices/{dev_id}",
        json={"display_name": "Updated Via PUT", "is_trusted": True},
        headers=auth_header,
    )
    assert r_put.status_code == 200
    assert r_put.json()["display_name"] == "Updated Via PUT"

    r_onb = client.post(
        "/api/v1/devices/onboard",
        json={"ip": "192.168.1.99", "mac": "AA:BB:CC:DD:EE:99", "hostname": "onboarded-box"},
        headers=auth_header,
    )
    assert r_onb.status_code == 200, r_onb.text


def test_integration_data_and_tailscale_endpoints(client, auth_header):
    dev_id, _, _ = _seed_device()
    for path in (
        "/api/v1/integrations/openwrt/data",
        "/api/v1/integrations/deco/data",
        f"/api/v1/integrations/deco/signal-history/{dev_id}",
        "/api/v1/integrations/adguard/data",
        "/api/v1/integrations/tailscale/devices",
    ):
        r = client.get(path, headers=auth_header)
        assert r.status_code == 200, f"{path} failed: {r.text}"
