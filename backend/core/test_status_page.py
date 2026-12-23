from datetime import datetime, timedelta, timezone

from app.core.db import commit, get_connection
from app.services.status_page import build_status_page_payload


def test_status_page_auth_and_sanitization(client, auth_header):
    conn = get_connection()
    try:
        conn.execute(
            "INSERT INTO service_monitors (id, name, kind, target, enabled) VALUES ('m1', 'Home Assistant', 'http', 'http://192.168.1.50:8123', TRUE)"
        )
        now = datetime.now(timezone.utc).replace(tzinfo=None, microsecond=0)
        conn.execute(
            "INSERT INTO wan_health_history (timestamp, target_type, target, reachable, latency_ms) VALUES (?, 'wan', '1.1.1.1', TRUE, 12.5)",
            [now],
        )
        conn.execute(
            "INSERT INTO service_monitor_history (monitor_id, timestamp, up, latency_ms) VALUES ('m1', ?, TRUE, 42.0)",
            [now],
        )
        conn.execute(
            "INSERT INTO service_monitor_history (monitor_id, timestamp, up, latency_ms) VALUES ('m1', ?, FALSE, NULL)",
            [now - timedelta(days=1)],
        )
        commit(conn)
    finally:
        conn.close()

    # Private by default -> 401 when unauthenticated
    assert client.get("/api/v1/status-page").status_code == 401
    assert client.get("/api/v1/status-page/config").status_code in (401, 403)

    # Authenticated request gets payload WITH internal targets
    authed_res = client.get("/api/v1/status-page", headers=auth_header)
    assert authed_res.status_code == 200, authed_res.text
    authed_data = authed_res.json()
    assert authed_data["overall"] == "operational"
    assert authed_data["wan"]["target"] == "1.1.1.1"
    assert authed_data["services"][0]["target"] == "http://192.168.1.50:8123"
    assert len(authed_data["wan"]["daily_bars"]) == 30
    assert len(authed_data["services"][0]["daily_bars"]) == 30
    assert authed_data["services"][0]["uptime_30d_pct"] == 50.0

    # Enable public access
    cfg_res = client.put("/api/v1/status-page/config", json={"public": True}, headers=auth_header)
    assert cfg_res.status_code == 200 and cfg_res.json()["public"] is True

    # Unauthenticated request now returns 200 WITHOUT internal targets
    pub_res = client.get("/api/v1/status-page")
    assert pub_res.status_code == 200, pub_res.text
    pub_data = pub_res.json()
    assert "target" not in pub_data["wan"]
    assert "target" not in pub_data["services"][0]
    assert "192.168.1.50" not in str(pub_data)
    assert "1.1.1.1" not in str(pub_data)

    # Disable again
    assert client.put("/api/v1/status-page/config", json={"public": False}, headers=auth_header).json()["public"] is False
    assert client.get("/api/v1/status-page").status_code == 401


def test_build_status_page_payload_empty_is_unknown(client):
    payload = build_status_page_payload(days=30, include_targets=False)
    assert payload["overall"] == "unknown"
    assert payload["wan"]["up"] is None
    assert len(payload["wan"]["daily_bars"]) == 30
