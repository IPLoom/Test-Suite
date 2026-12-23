import pytest

def test_onboarding_config_updates(client, auth_header):
    """Test that configuration items can be updated during/after onboarding with auth."""
    
    # 1. Update MQTT Config
    res = client.post("/api/v1/config/", json={
        "mqtt_host": "10.0.0.5",
        "mqtt_port": "1883"
    }, headers=auth_header)
    assert res.status_code == 200
    
    # Verify update
    res = client.get("/api/v1/config/mqtt_host", headers=auth_header)
    assert res.json()["value"] == "10.0.0.5"

    # 2. Update AdGuard URL
    res = client.put("/api/v1/config/adguard_url", json={"value": "http://adguard.local"}, headers=auth_header)
    assert res.status_code == 200
    
    # Verify update
    res = client.get("/api/v1/config/adguard_url", headers=auth_header)
    assert res.json()["value"] == "http://adguard.local"

def test_integration_endpoints_protected(client):
    """Verify that integration-specific endpoints are protected."""
    # Note: Using trailing slash if the router handles it
    res = client.post("/api/v1/integrations/openwrt/config", json={})
    assert res.status_code == 401
    
    res = client.get("/api/v1/integrations/adguard/config")
    assert res.status_code == 401

def test_bulk_config_update(client, auth_header):
    """Verify bulk config updates work correctly for multiple integration keys."""
    config_payload = {
        "mqtt_host": "mqtt.server.com",
        "openwrt_host": "192.168.1.1",
        "adguard_user": "admin_user",
        "default_subnet": "192.168.10.0/24"
    }
    
    res = client.post("/api/v1/config/", json=config_payload, headers=auth_header)
    assert res.status_code == 200
    
    # Verify a few
    res = client.get("/api/v1/config/openwrt_host", headers=auth_header)
    assert res.json()["value"] == "192.168.1.1"
    
    res = client.get("/api/v1/config/default_subnet", headers=auth_header)
    assert res.json()["value"] == "192.168.10.0/24"
