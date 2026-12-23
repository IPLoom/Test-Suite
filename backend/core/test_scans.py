import pytest
import time

def test_scan_lifecycle(client, auth_header):
    """Test creating and listing scans."""
    # 1. Create a scan
    payload = {
        "target": "192.168.1.0/24",
        "scan_type": "arp",
        "options": {"speed": "fast"}
    }
    res = client.post("/api/v1/scans/", json=payload, headers=auth_header)
    assert res.status_code == 200
    scan_id = res.json()["id"]
    assert res.json()["status"] == "queued"

    # 2. Get scan details
    res = client.get(f"/api/v1/scans/{scan_id}", headers=auth_header)
    assert res.status_code == 200
    assert res.json()["target"] == "192.168.1.0/24"

    # 3. List scans
    res = client.get("/api/v1/scans/", headers=auth_header)
    assert res.status_code == 200
    assert any(s["id"] == scan_id for s in res.json()["items"])

def test_trigger_discovery(client, auth_header):
    """Test triggering a global discovery scan."""
    res = client.post("/api/v1/scans/discovery", headers=auth_header)
    assert res.status_code == 200
    assert res.json()["status"] in ("enqueued", "already_active")

def test_cancel_scan(client, auth_header):
    """Test cancelling a queued scan."""
    # Create a queued scan
    res = client.post("/api/v1/scans/", json={"target": "8.8.8.8", "scan_type": "ping"}, headers=auth_header)
    scan_id = res.json()["id"]
    
    # Cancel it
    res = client.delete(f"/api/v1/scans/{scan_id}", headers=auth_header)
    assert res.status_code == 200
    
    # Verify status
    res = client.get(f"/api/v1/scans/{scan_id}", headers=auth_header)
    assert res.json()["status"] == "interrupted"

def test_clear_history(client, auth_header):
    """Test clearing all scan history."""
    # Create a scan first
    client.post("/api/v1/scans/", json={"target": "127.0.0.1", "scan_type": "ping"}, headers=auth_header)
    
    # Clear
    res = client.delete("/api/v1/scans/", headers=auth_header)
    assert res.status_code == 200
    
    # Verify list is empty
    res = client.get("/api/v1/scans/", headers=auth_header)
    assert res.json()["total"] == 0

def test_scan_gist(client, auth_header):
    """Verify scan summary (gist) endpoint."""
    res = client.get("/api/v1/scans/gist", headers=auth_header)
    assert res.status_code == 200
    assert "total_scans" in res.json()
    assert "scans_running" in res.json()
