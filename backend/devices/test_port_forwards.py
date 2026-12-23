from app.services.exposure import build_exposures_payload


def test_build_exposures_payload_normalization_and_risk():
    redirects = [
        {
            "name": "SSH Forward",
            "enabled": "1",
            "src": "wan",
            "src_dport": "2222",
            "dest_ip": "192.168.1.10",
            "dest_port": "22",
            "proto": ["tcp"],
        },
        {
            "name": "Disabled HTTP",
            "enabled": "0",
            "src": "wan",
            "src_dport": "80",
            "dest_ip": "192.168.1.11",
            "dest_port": "80",
            "proto": "tcp",
        },
        {
            "name": "Range High Risk",
            "src": "wan",
            "src_dport": "3380-3395",
            "dest_ip": "192.168.1.12",
            "dest_port": "3380-3395",
            "proto": "tcp udp",
        },
        {
            "name": "LAN Internal",
            "src": "lan",
            "src_dport": "22",
            "dest_ip": "192.168.1.10",
            "dest_port": "22",
            "proto": "tcp",
        },
    ]
    rules = [
        {
            "name": "Allow-WAN-Web",
            "enabled": "1",
            "src": "wan",
            "dest": "router",
            "dest_port": "8080",
            "target": "ACCEPT",
            "proto": "tcp",
        },
        {
            "name": "Drop-WAN-SSH",
            "enabled": "1",
            "src": "wan",
            "dest": "router",
            "dest_port": "22",
            "target": "DROP",
            "proto": "tcp",
        },
    ]
    device_map = {
        "192.168.1.10": {"id": "d1", "ip": "192.168.1.10", "name": "homelab-pi", "status": "online", "is_trusted": True},
    }

    payload = build_exposures_payload(redirects, rules, device_map)
    assert payload["configured"] is True
    assert payload["summary"]["port_forwards_total"] == 4
    assert payload["summary"]["port_forwards_exposed"] == 2
    assert payload["summary"]["firewall_rules_total"] == 2
    assert payload["summary"]["wan_rules_exposed"] == 1
    assert payload["summary"]["high_risk_count"] == 2

    ssh_fwd = next(x for x in payload["port_forwards"] if x["name"] == "SSH Forward")
    assert ssh_fwd["wan_exposed"] is True
    assert ssh_fwd["risk"] == "high"
    assert ssh_fwd["proto"] == "tcp"
    assert ssh_fwd["device"]["name"] == "homelab-pi"

    disabled_fwd = next(x for x in payload["port_forwards"] if x["name"] == "Disabled HTTP")
    assert disabled_fwd["wan_exposed"] is False
    assert disabled_fwd["risk"] == "low"

    lan_fwd = next(x for x in payload["port_forwards"] if x["name"] == "LAN Internal")
    assert lan_fwd["wan_exposed"] is False
    assert lan_fwd["risk"] == "low"

    web_rule = next(x for x in payload["firewall_rules"] if x["name"] == "Allow-WAN-Web")
    assert web_rule["wan_exposed"] is True
    assert web_rule["risk"] == "medium"

    drop_rule = next(x for x in payload["firewall_rules"] if x["name"] == "Drop-WAN-Web" or x["name"] == "Drop-WAN-SSH")
    assert drop_rule["wan_exposed"] is False
    assert drop_rule["risk"] == "low"


def test_exposures_endpoint_unconfigured_and_auth(client, auth_header):
    assert client.get("/api/v1/analytics/security/exposures").status_code in (401, 403)
    res = client.get("/api/v1/analytics/security/exposures", headers=auth_header)
    assert res.status_code == 200, res.text
    data = res.json()
    assert data["configured"] is False
    assert data["port_forwards"] == []
    assert data["firewall_rules"] == []
    assert data["summary"]["high_risk_count"] == 0
