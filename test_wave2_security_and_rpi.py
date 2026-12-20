import logging
import uuid
from unittest.mock import patch

import pytest

from app.core.db import commit, get_connection, init_db
from app.services.integrations import validate_integration_url
from app.services.integrations.tailscale import TailscaleClient


def test_config_discover_requires_auth_after_onboarding(client, auth_header):
    """GET /api/v1/config/discover must reject unauthenticated callers once a user exists."""
    res_unauth = client.get("/api/v1/config/discover")
    assert res_unauth.status_code == 401

    with patch("app.services.discovery.DiscoveryService.get_cached_discovery", return_value={"subnet": "192.168.1.0/24"}):
        res_auth = client.get("/api/v1/config/discover", headers=auth_header)
        assert res_auth.status_code == 200
        assert res_auth.json()["subnet"] == "192.168.1.0/24"


def test_validate_integration_url_blocks_ssrf_targets():
    assert validate_integration_url("http://192.168.1.1") == "http://192.168.1.1"
    assert validate_integration_url("https://adguard.lan:3000") == "https://adguard.lan:3000"
    assert validate_integration_url("192.168.68.1", allow_bare_host=True) == "192.168.68.1"

    for bad in [
        "http://169.254.169.254/latest/meta-data",
        "http://metadata.google.internal/",
        "file:///etc/passwd",
        "ftp://192.168.1.1",
        "http://0.0.0.0:8000",
        "http://[fe80::1]/",
    ]:
        with pytest.raises(ValueError):
            validate_integration_url(bad)


def test_tailscale_client_url_encodes_tailnet():
    ts = TailscaleClient(api_key="tskey-test", tailnet="../admin/keys")
    assert "/" not in ts._encoded_tailnet
    assert ts._encoded_tailnet == "..%2Fadmin%2Fkeys"
    ts.client.close()


def test_pagination_bounds_prevent_zero_division_500(client, auth_header):
    """limit=0 or out-of-range hours must return 422 instead of 500 ZeroDivisionError."""
    for url in [
        "/api/v1/scans/?limit=0",
        "/api/v1/analytics/usage-details?limit=0",
        "/api/v1/analytics/security/untrusted?limit=0",
        "/api/v1/events/stats?hours=99999",
        "/api/v1/events/?limit=0",
        "/api/v1/notifications/?limit=0",
    ]:
        res = client.get(url, headers=auth_header)
        assert res.status_code == 422, f"Expected 422 for {url}, got {res.status_code}: {res.text}"


def test_init_db_preserves_offline_mac_less_devices():
    """ADR-010: migrate_db() must not delete offline devices with mac IS NULL on restart."""
    dev_id = str(uuid.uuid4())
    conn = get_connection()
    try:
        conn.execute(
            "INSERT INTO devices (id, ip, mac, name, display_name, status, is_trusted) VALUES (?, '10.88.0.5', NULL, 'l3-host', 'L3 Host', 'offline', TRUE)",
            [dev_id],
        )
        commit(conn)
    finally:
        conn.close()

    init_db()

    conn = get_connection()
    try:
        row = conn.execute("SELECT name, status FROM devices WHERE id = ?", [dev_id]).fetchone()
        assert row == ("l3-host", "offline")
    finally:
        conn.close()


@pytest.mark.asyncio
async def test_batch_upsert_mac_less_does_not_hijack_mac_device():
    """ADR-010: MAC-less scan result on reused IP must not overwrite an existing MAC-bearing device."""
    from app.services.devices import batch_upsert_devices

    dev_id = str(uuid.uuid4())
    conn = get_connection()
    try:
        conn.execute(
            "INSERT INTO devices (id, ip, mac, name, display_name, status) VALUES (?, '192.168.50.10', 'aa:bb:cc:dd:ee:50', 'orig-laptop', 'Orig Laptop', 'offline')",
            [dev_id],
        )
        commit(conn)
    finally:
        conn.close()

    await batch_upsert_devices([{"ip": "192.168.50.10", "mac": None, "hostname": "new-unknown"}])

    conn = get_connection()
    try:
        orig = conn.execute("SELECT status, name FROM devices WHERE id = ?", [dev_id]).fetchone()
        assert orig == ("offline", "orig-laptop")
        total_at_ip = conn.execute("SELECT COUNT(*) FROM devices WHERE ip = '192.168.50.10'").fetchone()[0]
        assert total_at_ip == 2
    finally:
        conn.close()


def test_mqtt_module_does_not_attach_unbounded_debug_file_handler():
    import app.services.mqtt as mqtt_mod

    file_handlers = [
        h for h in mqtt_mod.logger.handlers
        if isinstance(h, logging.FileHandler) and h.baseFilename.endswith("mqtt_debug.log")
    ]
    assert file_handlers == []
