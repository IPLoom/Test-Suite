import asyncio
from datetime import datetime, timedelta, timezone
from unittest.mock import AsyncMock, MagicMock, patch

from app.core.date_utils import now as utc_now
from app.core.db import get_connection, commit
from app.services.alerting import compute_webhook_signature, send_to_channel
from app.services.devices import recalculate_device_status
from app.services.digest import build_network_digest, should_send_scheduled_digest


def test_webhook_hmac_custom_headers_and_retry(client, auth_header):
    # ntfy should be rejected now
    r_ntfy = client.post(
        "/api/v1/alerts/channels",
        json={"name": "Old", "channel_type": "ntfy", "config": {"topic": "x"}, "events": ["wan_down"]},
        headers=auth_header,
    )
    assert r_ntfy.status_code == 422

    # webhook with secret + custom headers accepted
    r = client.post(
        "/api/v1/alerts/channels",
        json={
            "name": "Alberto Home Butler",
            "channel_type": "webhook",
            "config": {
                "url": "https://alberto.example.com/hooks/iploom",
                "secret": "topsecret",
                "headers": {"Authorization": "Bearer abc123", "X-Custom": "yes"},
            },
            "events": ["new_device", "device_offline", "network_digest"],
        },
        headers=auth_header,
    )
    assert r.status_code == 200, r.text

    # Verify HMAC-SHA256 signature, custom headers, and 1 retry on 500 -> 200
    captured = []
    resp_500 = MagicMock(status_code=500)
    resp_200 = MagicMock(status_code=200)
    resp_200.raise_for_status = MagicMock()

    async def fake_post(url, content=None, headers=None, **kwargs):
        captured.append((url, content, headers))
        return resp_500 if len(captured) == 1 else resp_200

    mock_client = AsyncMock()
    mock_client.__aenter__.return_value = mock_client
    mock_client.post = AsyncMock(side_effect=fake_post)

    with patch("app.services.alerting.httpx.AsyncClient", return_value=mock_client), \
         patch("app.services.alerting.asyncio.sleep", new=AsyncMock()):
        ok, detail = asyncio.run(
            send_to_channel(
                "webhook",
                {
                    "url": "https://alberto.example.com/hooks/iploom",
                    "secret": "topsecret",
                    "headers": {"Authorization": "Bearer abc123"},
                },
                event_type="new_device",
                title="New device",
                message="Phone joined",
                severity="INFO",
                target="dev-1",
                details={"ip": "192.168.1.55"},
            )
        )

    assert ok is True
    assert detail == "HTTP 200"
    assert len(captured) == 2  # retried once after 500
    _, raw_body, headers = captured[1]
    assert headers["Authorization"] == "Bearer abc123"
    assert headers["X-IPLoom-Secret"] == "topsecret"
    assert headers["X-IPLoom-Signature"] == compute_webhook_signature("topsecret", raw_body)


def test_watched_device_offline_and_recovery_dispatches_alerts(client, auth_header):
    now_dt = utc_now()
    conn = get_connection()
    try:
        conn.execute("""
            INSERT INTO devices (id, ip, mac, name, display_name, status, watch_uptime, first_seen, last_seen)
            VALUES ('dev-nas', '192.168.1.10', '00:11:32:00:00:01', 'nas', 'Home NAS', 'online', TRUE, ?, ?)
        """, [now_dt - timedelta(days=5), now_dt])
        conn.execute("""
            INSERT INTO device_discovery_sources (device_id, source, status, last_seen)
            VALUES ('dev-nas', 'ping_scan', 'offline', ?)
        """, [now_dt - timedelta(hours=2)])
        commit(conn)

        with patch("app.services.alerting.dispatch_alert_fire_and_forget") as mock_dispatch:
            recalculate_device_status(conn, "dev-nas")
            commit(conn)
            assert mock_dispatch.called
            assert mock_dispatch.call_args.kwargs["event_type"] == "device_offline"
            assert mock_dispatch.call_args.kwargs["target"] == "dev-nas"

        # Now bring it back online -> device_recovered
        conn.execute(
            "UPDATE device_discovery_sources SET status = 'online', last_seen = ? WHERE device_id = 'dev-nas'",
            [utc_now()],
        )
        with patch("app.services.alerting.dispatch_alert_fire_and_forget") as mock_dispatch:
            recalculate_device_status(conn, "dev-nas")
            commit(conn)
            assert mock_dispatch.called
            assert mock_dispatch.call_args.kwargs["event_type"] == "device_recovered"
    finally:
        conn.close()


def test_network_digest_config_schedule_and_send(client, auth_header):
    # Update digest schedule
    r = client.put(
        "/api/v1/alerts/digest",
        json={"enabled": True, "frequency": "weekly", "hour": 9, "day_of_week": 1},
        headers=auth_header,
    )
    assert r.status_code == 200
    assert r.json()["frequency"] == "weekly"
    assert r.json()["hour"] == 9

    # Schedule predicate check
    tue_9am = datetime(2026, 12, 22, 9, 5, tzinfo=timezone.utc)  # Tuesday = 1
    assert should_send_scheduled_digest({"enabled": True, "frequency": "weekly", "hour": 9, "day_of_week": 1}, tue_9am) is True
    assert should_send_scheduled_digest({"enabled": True, "frequency": "weekly", "hour": 9, "day_of_week": 0}, tue_9am) is False
    assert should_send_scheduled_digest(
        {"enabled": True, "frequency": "weekly", "hour": 9, "day_of_week": 1, "last_sent_at": tue_9am.isoformat()},
        tue_9am,
    ) is False

    # Build and send via API
    digest = build_network_digest(24)
    assert "devices" in digest["details"]
    assert "wan" in digest["details"]

    r_send = client.post("/api/v1/alerts/digest/send", headers=auth_header)
    assert r_send.status_code == 200, r_send.text
    assert "digest" in r_send.json()
