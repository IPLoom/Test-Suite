import io
import json
import logging
from pathlib import Path
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent / "IPLoom-Home-Network-Management-System"


def test_secret_key_not_hardcoded_default():
    from app.core.config import get_settings

    settings = get_settings()
    assert settings.secret_key != "supersecretkey"
    assert len(settings.secret_key) >= 32


def test_cors_does_not_allow_arbitrary_origin_with_credentials(client):
    res = client.options(
        "/api/v1/auth/setup-status",
        headers={
            "Origin": "https://evil.example.com",
            "Access-Control-Request-Method": "GET",
        },
    )
    assert res.headers.get("access-control-allow-origin") != "https://evil.example.com"
    assert not (
        res.headers.get("access-control-allow-origin") == "*"
        and res.headers.get("access-control-allow-credentials") == "true"
    )


def test_asset_upload_rejects_svg_xss(client, auth_header):
    svg = b'<svg xmlns="http://www.w3.org/2000/svg"><script>alert(1)</script></svg>'
    res = client.post(
        "/api/v1/assets/upload",
        headers=auth_header,
        data={"name": "xss", "type": "brand"},
        files={"file": ("xss.svg", io.BytesIO(svg), "image/svg+xml")},
    )
    assert res.status_code == 400


def test_asset_upload_rejects_oversized_file(client, auth_header):
    big_png = b"\x89PNG\r\n\x1a\n" + b"0" * (2 * 1024 * 1024 + 10)
    res = client.post(
        "/api/v1/assets/upload",
        headers=auth_header,
        data={"name": "huge", "type": "brand"},
        files={"file": ("huge.png", io.BytesIO(big_png), "image/png")},
    )
    assert res.status_code == 413


def test_openwrt_reserve_rejects_shell_injection_mac(client, auth_header):
    malicious_mac = "aa:bb:cc:dd:ee:ff'; id; echo '"
    res = client.post(
        f"/api/v1/integrations/openwrt/devices/{malicious_mac}/reserve",
        headers=auth_header,
        json={"ip": "192.168.1.50"},
    )
    assert res.status_code == 400

    res2 = client.post(
        f"/api/v1/integrations/openwrt/devices/{malicious_mac}/unreserve",
        headers=auth_header,
    )
    assert res2.status_code == 400


def test_openwrt_service_rejects_invalid_mac():
    from app.services.integrations.openwrt import OpenWRTClient

    ow = OpenWRTClient("http://192.168.1.1", "root", "pass")
    with pytest.raises(ValueError):
        ow.reserve_ip("aa:bb:cc:dd:ee:ff'; reboot; '", "192.168.1.50")
    with pytest.raises(ValueError):
        ow.unreserve_ip("$(whoami)")


@pytest.mark.asyncio
async def test_audit_scanner_blocks_flag_injection_and_uses_separator():
    from app.services.scanners.audit_scanner import AuditScanner

    scanner = AuditScanner()
    with patch.object(scanner, "is_nmap_available", return_value=True):
        with patch("asyncio.create_subprocess_exec", new_callable=AsyncMock) as mock_exec:
            # Flag-like target must be rejected before invoking nmap
            res = await scanner.scan("-oN /tmp/pwned")
            assert res == []
            mock_exec.assert_not_called()

            # Valid IP must include `--` before target
            fake_proc = MagicMock()
            fake_proc.returncode = 0
            fake_proc.communicate = AsyncMock(return_value=(b"<nmaprun></nmaprun>", b""))
            mock_exec.return_value = fake_proc

            await scanner.scan("192.168.1.10")
            args = mock_exec.call_args.args
            assert "--" in args
            assert args[args.index("--") + 1] == "192.168.1.10"


def test_onboard_device_rejects_invalid_ip(client, auth_header):
    res = client.post(
        "/api/v1/devices/onboard",
        headers=auth_header,
        json={"ip": "--script=http-title", "mac": "aa:bb:cc:dd:ee:ff"},
    )
    assert res.status_code == 400


def test_tailscale_config_masks_api_key(client, auth_header):
    save_res = client.post(
        "/api/v1/integrations/tailscale/config",
        headers=auth_header,
        json={"api_key": "tskey-api-secret-value-123", "tailnet": "example.com", "enabled": True},
    )
    assert save_res.status_code == 200

    get_res = client.get("/api/v1/integrations/tailscale/config", headers=auth_header)
    assert get_res.status_code == 200
    body = get_res.json()
    assert body["api_key"] != "tskey-api-secret-value-123"
    assert body["api_key"] == "******"

    # Re-saving with masked placeholder must preserve real key in DB
    resave = client.post(
        "/api/v1/integrations/tailscale/config",
        headers=auth_header,
        json={"api_key": "******", "tailnet": "example.com", "enabled": False},
    )
    assert resave.status_code == 200

    from app.core.db import get_connection

    conn = get_connection()
    try:
        row = conn.execute("SELECT config FROM integrations WHERE name = 'tailscale'").fetchone()
        stored = json.loads(row[0])
        assert stored["api_key"] == "tskey-api-secret-value-123"
        assert stored["enabled"] is False
    finally:
        conn.close()


def test_config_masks_secrets_in_response_and_logs(client, auth_header, caplog):
    secret_val = "super-secret-mqtt-pass-999"
    with caplog.at_level(logging.INFO):
        put_res = client.put(
            "/api/v1/config/mqtt_password",
            headers=auth_header,
            json={"value": secret_val},
        )
    assert put_res.status_code == 200
    assert secret_val not in caplog.text

    get_one = client.get("/api/v1/config/mqtt_password", headers=auth_header)
    assert get_one.status_code == 200
    assert get_one.json()["value"] != secret_val

    get_all = client.get("/api/v1/config/", headers=auth_header)
    assert get_all.status_code == 200
    items = {item["key"]: item["value"] for item in get_all.json()}
    assert items.get("mqtt_password") != secret_val


def test_login_rate_limit_and_inactive_user(client, auth_header):
    from app.core.db import get_connection, commit

    # Inactive user cannot login
    conn = get_connection()
    try:
        conn.execute("UPDATE users SET is_active = FALSE WHERE username = 'testadmin'")
        commit()
    finally:
        conn.close()

    res_inactive = client.post(
        "/api/v1/auth/login",
        data={"username": "testadmin", "password": "password123"},
    )
    assert res_inactive.status_code in (401, 403)

    # Re-enable user and hammer wrong passwords until 429
    conn = get_connection()
    try:
        conn.execute("UPDATE users SET is_active = TRUE WHERE username = 'testadmin'")
        commit()
    finally:
        conn.close()

    statuses = []
    for _ in range(12):
        r = client.post(
            "/api/v1/auth/login",
            data={"username": "testadmin", "password": "wrong-password"},
        )
        statuses.append(r.status_code)
    assert 429 in statuses


def test_docker_and_compose_hardening():
    dockerfile = (REPO_ROOT / "Dockerfile").read_text(encoding="utf-8")
    assert "COPY backend/.env" not in dockerfile

    compose = (REPO_ROOT / "docker-compose.yml").read_text(encoding="utf-8")
    assert "portainer/agent" not in compose
    assert "docker.sock" not in compose

    start_sh = (REPO_ROOT / "backend" / "start.sh").read_text(encoding="utf-8")
    # Must not unconditionally overwrite APP_ENV from .env
    assert 'if [ -z "$APP_ENV" ]' in start_sh or '${APP_ENV:-' in start_sh
