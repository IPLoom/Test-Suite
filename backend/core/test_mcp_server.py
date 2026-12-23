"""Tests for scoped API keys and the official mcp v2 read-only Streamable HTTP server."""

from app.core.api_keys import create_api_key, revoke_api_key, set_mcp_enabled
from app.core.date_utils import now as utc_now
from app.core.db import commit, get_connection


def _seed_sample_device():
    now = utc_now().replace(tzinfo=None)
    conn = get_connection()
    try:
        conn.execute(
            "INSERT INTO devices (id, ip, mac, name, display_name, status, last_seen, first_seen) VALUES (?, ?, ?, ?, ?, 'online', ?, ?)",
            ["mcp-dev-1", "192.168.1.99", "AA:BB:CC:DD:EE:99", "nas", "Home NAS", now, now],
        )
        commit(conn)
    finally:
        conn.close()


def test_api_keys_rest_crud(client, auth_header):
    # Status endpoint
    st = client.get("/api/v1/api-keys/mcp/status", headers=auth_header)
    assert st.status_code == 200
    assert st.json()["enabled"] is True
    assert "get_network_overview" in st.json()["tools"]

    # Create key -> plaintext shown once
    created = client.post("/api/v1/api-keys/keys", json={"name": "Test Client", "expires_days": 30}, headers=auth_header)
    assert created.status_code == 200
    data = created.json()
    assert data["key"].startswith("iplm_")
    assert data["scopes"] == ["read"]
    key_id = data["id"]

    # List keys -> never returns plaintext `key`
    listed = client.get("/api/v1/api-keys/keys", headers=auth_header)
    assert listed.status_code == 200
    found = [k for k in listed.json() if k["id"] == key_id]
    assert len(found) == 1
    assert "key" not in found[0]
    assert found[0]["is_active"] is True

    # Revoke
    rev = client.post(f"/api/v1/api-keys/keys/{key_id}/revoke", headers=auth_header)
    assert rev.status_code == 200
    listed2 = client.get("/api/v1/api-keys/keys", headers=auth_header).json()
    assert [k for k in listed2 if k["id"] == key_id][0]["is_active"] is False

    # Delete
    dele = client.delete(f"/api/v1/api-keys/keys/{key_id}", headers=auth_header)
    assert dele.status_code == 200


def test_mcp_auth_and_disabled_guards(client, auth_header):
    set_mcp_enabled(True)
    headers_base = {"Content-Type": "application/json", "Accept": "application/json"}

    # Missing key -> 401
    r = client.post("/mcp/", json={"jsonrpc": "2.0", "id": 1, "method": "tools/list"}, headers=headers_base)
    assert r.status_code == 401

    # Invalid key -> 401
    r = client.post(
        "/mcp/",
        json={"jsonrpc": "2.0", "id": 1, "method": "tools/list"},
        headers={**headers_base, "Authorization": "Bearer iplm_bogus"},
    )
    assert r.status_code == 401

    # Revoked key -> 401
    k = create_api_key("Revoked Key")
    revoke_api_key(k["id"])
    r = client.post(
        "/mcp/",
        json={"jsonrpc": "2.0", "id": 1, "method": "tools/list"},
        headers={**headers_base, "Authorization": f"Bearer {k['key']}"},
    )
    assert r.status_code == 401

    # Globally disabled -> 403
    k2 = create_api_key("Disabled Test")
    set_mcp_enabled(False)
    try:
        r = client.post(
            "/mcp/",
            json={"jsonrpc": "2.0", "id": 1, "method": "tools/list"},
            headers={**headers_base, "Authorization": f"Bearer {k2['key']}"},
        )
        assert r.status_code == 403
    finally:
        set_mcp_enabled(True)


def test_mcp_tools_list_and_read_call(client, auth_header):
    from starlette.testclient import TestClient

    _seed_sample_device()
    set_mcp_enabled(True)
    k = create_api_key("Reader Key")
    headers = {
        "Content-Type": "application/json",
        "Accept": "application/json, text/event-stream",
        "Authorization": f"Bearer {k['key']}",
    }

    with TestClient(client.app) as tc:
        # Initialize
        init = tc.post(
            "/mcp/",
            json={
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {
                    "protocolVersion": "2025-03-26",
                    "capabilities": {},
                    "clientInfo": {"name": "pytest", "version": "1.0"},
                },
            },
            headers=headers,
        )
        assert init.status_code == 200
        assert init.json()["result"]["serverInfo"]["name"] == "iploom"

        # List tools
        listed = tc.post(
            "/mcp/",
            json={"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
            headers=headers,
        )
        assert listed.status_code == 200
        tool_names = [t["name"] for t in listed.json()["result"]["tools"]]
        assert "get_network_overview" in tool_names
        assert "list_devices" in tool_names
        assert "get_pending_offline" in tool_names

        # Call ALL read tools to ensure zero runtime/signature regressions
        for tool_name, tool_args in [
            ("get_network_overview", {}),
            ("list_devices", {"limit": 5}),
            ("get_device", {"device_id": "mcp-dev-1"}),
            ("get_pending_offline", {}),
            ("get_device_policies", {}),
            ("list_groups", {}),
            ("get_wan_status", {}),
            ("get_wan_speedtests", {"limit": 5}),
            ("list_service_monitors", {}),
            ("get_security_score", {}),
            ("get_traffic_summary", {"range": "24h"}),
            ("get_dns_summary", {"range": "24h"}),
            ("get_dns_anomalies", {"range": "24h"}),
            ("get_usage_peak_hours", {"kind": "traffic", "range": "7d"}),
            ("compare_devices", {"device_ids": ["mcp-dev-1"], "metric": "traffic", "range": "7d"}),
            ("get_integration_health", {}),
            ("get_connectivity_events", {"limit": 5}),
            ("list_scans", {"limit": 5}),
        ]:
            called = tc.post(
                "/mcp/",
                json={"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": tool_name, "arguments": tool_args}},
                headers=headers,
            )
            assert called.status_code == 200, f"{tool_name} HTTP {called.status_code}"
            res_body = called.json()["result"]
            assert not res_body.get("isError"), f"{tool_name} returned error: {res_body}"
            if tool_name == "get_network_overview":
                text = res_body["content"][0]["text"]
                assert '"online": 1' in text or '"online":1' in text
