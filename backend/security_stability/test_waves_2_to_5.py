import json
from datetime import timedelta
from unittest.mock import MagicMock, patch

from app.core.date_utils import now as utc_now
from app.core.db import get_connection, commit
from app.core.dns_db import get_dns_connection
from app.services.alerting import _check_and_mark_cooldown
from app.services.integrations.openwrt import OpenWRTClient
from app.services.integrations.pihole import PiHoleClient
from app.services.integrations.providers import BaseDNSProvider
from app.services.scanners.snmp_scanner import _build_snmp_packet, _decode_oid, _encode_oid


def test_wave2_alert_channels_crud_and_cooldown(client, auth_header):
    res = client.get("/api/v1/alerts/event-types", headers=auth_header)
    assert res.status_code == 200
    assert any(e["id"] == "port_drift" for e in res.json())

    # SSRF block on metadata URL
    bad = client.post(
        "/api/v1/alerts/channels",
        json={"name": "Bad", "channel_type": "webhook", "config": {"url": "http://169.254.169.254/latest"}, "events": ["wan_down"]},
        headers=auth_header,
    )
    assert bad.status_code == 400

    # Create valid channel with secret
    created = client.post(
        "/api/v1/alerts/channels",
        json={
            "name": "Ops Hook",
            "channel_type": "webhook",
            "config": {"url": "https://hooks.example.com/iploom", "secret": "s3cr3t"},
            "events": ["new_device", "port_drift"],
            "cooldown_seconds": 120,
        },
        headers=auth_header,
    )
    assert created.status_code == 200
    cid = created.json()["id"]

    # Secret must be masked on GET
    listed = client.get("/api/v1/alerts/channels", headers=auth_header).json()
    assert len(listed) == 1
    assert listed[0]["config"]["secret"] == "******"

    # Update & delete
    upd = client.put(f"/api/v1/alerts/channels/{cid}", json={"enabled": False}, headers=auth_header)
    assert upd.status_code == 200
    dele = client.delete(f"/api/v1/alerts/channels/{cid}", headers=auth_header)
    assert dele.status_code == 200

    # Cooldown deduplication
    assert _check_and_mark_cooldown("ch-test", "port_drift", "dev-1", 60) is True
    assert _check_and_mark_cooldown("ch-test", "port_drift", "dev-1", 60) is False
    assert _check_and_mark_cooldown("ch-test", "port_drift", "dev-2", 60) is True


def test_wave3_wan_config_status_and_history(client, auth_header):
    cfg = client.put(
        "/api/v1/wan/config",
        json={"enabled": True, "interval_seconds": 45, "gateway_ip": "192.168.1.1", "wan_target": "1.1.1.1", "wan_port": 443, "check_public_ip": True},
        headers=auth_header,
    )
    assert cfg.status_code == 200
    assert cfg.json()["interval_seconds"] == 45

    now = utc_now()
    conn = get_connection()
    try:
        conn.execute(
            """
            INSERT INTO wan_health_history (timestamp, target, target_type, reachable, latency_ms, packet_loss_pct, public_ip)
            VALUES
                (?, '1.1.1.1', 'wan', TRUE, 12.5, 0.0, '203.0.113.42'),
                (?, '1.1.1.1', 'wan', TRUE, 18.5, 0.0, '203.0.113.42'),
                (?, '192.168.1.1', 'gateway', TRUE, 1.2, 0.0, NULL)
            """,
            [now - timedelta(minutes=2), now - timedelta(minutes=1), now - timedelta(minutes=1)],
        )
        commit(conn)
    finally:
        conn.close()

    st = client.get("/api/v1/wan/status", headers=auth_header)
    assert st.status_code == 200
    body = st.json()
    assert body["wan"]["reachable"] is True
    assert body["public_ip"] == "203.0.113.42"
    assert body["uptime_24h_pct"] == 100.0
    assert body["gateway"]["target"] == "192.168.1.1"

    hist = client.get("/api/v1/wan/history?range=24h", headers=auth_header)
    assert hist.status_code == 200
    assert len(hist.json()) == 3


def test_wave4_openwrt_health_parsers():
    ow = OpenWRTClient("http://192.168.1.1", "root", "pass")
    with patch.object(ow, "_call") as mock_call:
        mock_call.side_effect = [
            {"uptime": 3600, "load": [65536, 32768, 16384], "memory": {"total": 1000, "free": 400, "available": 600}},
            {"up": True, "uptime": 3500, "l3_device": "eth0.2", "proto": "dhcp", "ipv4-address": [{"address": "203.0.113.10"}], "dns-server": ["1.1.1.1"]},
            {"values": {"cfg1": {".type": "redirect", "name": "SSH", "proto": "tcp", "src": "wan", "src_dport": "2222", "dest_ip": "192.168.1.50", "dest_port": "22"}}},
        ]
        sys_info = ow.get_system_info()
        wan_info = ow.get_wan_status()
        forwards = ow.get_port_forwards()

    assert sys_info["load_1m"] == 1.0
    assert wan_info["ipv4"] == "203.0.113.10"
    assert len(forwards) == 1 and forwards[0]["dest_ip"] == "192.168.1.50"


def test_wave5_pihole_sync_and_snmp_ber():
    assert issubclass(PiHoleClient, BaseDNSProvider)

    # Seed pihole config
    conn = get_connection()
    try:
        conn.execute(
            "INSERT OR REPLACE INTO integrations (name, config) VALUES ('pihole', ?)",
            [json.dumps({"url": "http://192.168.1.3", "password": "pw", "enabled": True, "verified": True})],
        )
        commit(conn)
    finally:
        conn.close()

    now_ts = utc_now().timestamp()
    ph = PiHoleClient("http://192.168.1.3", "pw")
    mock_http = MagicMock()

    def _fake_post(url, json=None, headers=None):
        r = MagicMock()
        r.raise_for_status = MagicMock()
        r.json.return_value = {"session": {"valid": True, "sid": "sid123"}}
        return r

    def _fake_get(url, params=None, headers=None):
        r = MagicMock()
        r.raise_for_status = MagicMock()
        r.json.return_value = {
            "queries": [
                {"time": now_ts, "domain": "ads.doubleclick.net", "type": "A", "status": "GRAVITY", "client": {"ip": "192.168.1.50"}, "reply": {"type": "IP", "time": 0.002}},
                {"time": now_ts + 1, "domain": "api.netflix.com", "type": "A", "status": "CACHE", "client": {"ip": "192.168.1.50"}, "reply": {"type": "IP", "time": 0.001}},
            ]
        }
        return r

    mock_http.post.side_effect = _fake_post
    mock_http.get.side_effect = _fake_get
    ph.client = mock_http

    assert ph.sync(force=True) is True
    conn_dns = get_dns_connection()
    try:
        cnt = conn_dns.execute("SELECT COUNT(*) FROM dns_logs").fetchone()[0]
        assert cnt == 2
    finally:
        conn_dns.close()

    # SNMP OID BER round-trip
    oid_tlv = _encode_oid("1.3.6.1.2.1.1.1.0")
    assert _decode_oid(oid_tlv[2:]) == "1.3.6.1.2.1.1.1.0"
    pkt = _build_snmp_packet("public", 0xA0, 1, ["1.3.6.1.2.1.1.1.0"])
    assert pkt[0] == 0x30 and len(pkt) > 20
