from types import SimpleNamespace
from unittest.mock import MagicMock, patch

from app.routers.tools import build_magic_packet, parse_ping_output

API = "/api/v1/tools"


def test_tools_require_auth(client):
    assert client.post(f"{API}/wol", json={"mac": "aa:bb:cc:dd:ee:ff"}).status_code in (401, 403)
    assert client.post(f"{API}/ping", json={"ip": "192.168.1.1"}).status_code in (401, 403)


def test_wol_magic_packet_and_validation(client, auth_header):
    pkt = build_magic_packet("AA:BB:CC:DD:EE:FF")
    assert len(pkt) == 102 and pkt[:6] == b"\xff" * 6

    assert client.post(f"{API}/wol", json={"mac": "not-a-valid-mac"}, headers=auth_header).status_code == 400

    with patch("app.routers.tools._send_udp_broadcast") as mock_send:
        r = client.post(f"{API}/wol", json={"mac": "aa:bb:cc:dd:ee:ff"}, headers=auth_header)
        assert r.status_code == 200
        assert r.json()["status"] == "sent"
        mock_send.assert_called_once()


def test_ping_parser_and_endpoint(client, auth_header):
    unix_out = "3 packets transmitted, 3 received, 0% packet loss\nrtt min/avg/max/mdev = 0.5/1.2/2.1/0.3 ms\n"
    p1 = parse_ping_output(unix_out)
    assert p1["reachable"] is True and p1["avg_ms"] == 1.2 and p1["packet_loss_pct"] == 0.0

    win_out = "Packets: Sent = 3, Received = 3, Lost = 0 (0% loss),\nMinimum = 1ms, Maximum = 4ms, Average = 2ms\n"
    p2 = parse_ping_output(win_out)
    assert p2["reachable"] is True and p2["avg_ms"] == 2.0

    assert client.post(f"{API}/ping", json={"ip": "not-an-ip"}, headers=auth_header).status_code == 400

    with patch("app.routers.tools.subprocess.run", return_value=SimpleNamespace(stdout=unix_out, stderr="")):
        r = client.post(f"{API}/ping", json={"ip": "192.168.1.1", "count": 3}, headers=auth_header)
        assert r.status_code == 200
        assert r.json()["reachable"] is True and r.json()["avg_ms"] == 1.2
