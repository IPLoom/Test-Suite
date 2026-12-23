import pytest
import uuid

def test_device_crud_flow(client, auth_header):
    """Test full CRUD lifecycle for a device."""
    device_id = str(uuid.uuid4())
    mac = "00:11:22:33:44:55"
    ip = "192.168.1.100"
    
    # 1. Create (via Import or just use existing DB state, but here we test the API)
    # The current API doesn't have a direct 'POST /devices' for single creation, 
    # it uses scans or import. We'll use import for testing.
    new_device = {
        "id": device_id,
        "ip": ip,
        "mac": mac,
        "name": "Test-Device",
        "display_name": "Test Device",
        "device_type": "workstation",
        "status": "online",
        "is_trusted": False,
        "attributes": {"os": "Linux"},
        "open_ports": []
    }
    
    res = client.post("/api/v1/devices/import/json", json=[new_device], headers=auth_header)
    assert res.status_code == 200
    assert res.json()["imported"] == 1

    # 2. Read (Single)
    res = client.get(f"/api/v1/devices/{device_id}", headers=auth_header)
    assert res.status_code == 200
    assert res.json()["ip"] == ip
    assert res.json()["mac"] == mac

    # 3. Update (PATCH)
    res = client.patch(f"/api/v1/devices/{device_id}", json={"display_name": "Updated Name", "is_trusted": True}, headers=auth_header)
    assert res.status_code == 200
    assert res.json()["display_name"] == "Updated Name"
    assert res.json()["is_trusted"] is True

    # 4. List & Filter
    res = client.get("/api/v1/devices/?search=Updated", headers=auth_header)
    assert res.status_code == 200
    assert len(res.json()["items"]) >= 1
    assert any(d["id"] == device_id for d in res.json()["items"])

    # 5. Delete
    res = client.delete(f"/api/v1/devices/{device_id}", headers=auth_header)
    assert res.status_code == 200
    
    # Verify deletion
    res = client.get(f"/api/v1/devices/{device_id}", headers=auth_header)
    assert res.status_code == 404

def test_device_list_pagination_and_sorting(client, auth_header):
    """Verify pagination and sorting logic."""
    # Seed multiple devices
    devices = []
    for i in range(5):
        devices.append({
            "id": f"dev_{i}",
            "ip": f"10.0.0.{100+i}",
            "mac": f"00:00:00:00:00:0{i}",
            "display_name": f"Device {i}",
            "status": "online"
        })
    client.post("/api/v1/devices/import/json", json=devices, headers=auth_header)

    # Test sorting
    res = client.get("/api/v1/devices/?sort_by=ip&sort_order=desc&limit=2", headers=auth_header)
    assert res.status_code == 200
    items = res.json()["items"]
    assert len(items) == 2
    # IP 10.0.0.104 should be first in desc
    assert items[0]["ip"] == "10.0.0.104"

    # Test pagination
    res = client.get("/api/v1/devices/?page=2&limit=2", headers=auth_header)
    assert res.status_code == 200
    assert res.json()["page"] == 2
    assert len(res.json()["items"]) == 2

def test_device_export_import(client, auth_header):
    """Test bulk export and re-import."""
    # Ensure some data exists
    client.post("/api/v1/devices/import/json", json=[{
        "id": "exp-1", "ip": "1.1.1.1", "mac": "aa:bb:cc:dd:ee:ff", "display_name": "Export Test"
    }], headers=auth_header)

    # Export
    res = client.get("/api/v1/devices/export/json", headers=auth_header)
    assert res.status_code == 200
    data = res.json()["items"]
    assert len(data) >= 1
    
    # Modify data for re-import
    data[0]["display_name"] = "Imported Again"
    
    # Import
    res = client.post("/api/v1/devices/import/json", json=data, headers=auth_header)
    assert res.status_code == 200
    assert res.json()["imported"] >= 1

    # Verify change
    res = client.get("/api/v1/devices/exp-1", headers=auth_header)
    assert res.json()["display_name"] == "Imported Again"
