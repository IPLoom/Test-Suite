import pytest
import uuid

def test_setup_status_transitions(client):
    """Test the progression of setup status from fresh install to completed onboarding."""
    # 1. Fresh install
    res = client.get("/api/v1/auth/setup-status")
    assert res.status_code == 200
    assert res.json()["user_exists"] is False
    assert res.json()["needs_setup"] is True
    assert res.json()["setup_completed"] is False

    # 2. Register first user
    username = "admin"
    client.post("/api/v1/auth/register", json={
        "username": username,
        "password": "securepassword",
        "full_name": "Initial Admin",
        "region": "EU"
    })

    # 3. Status after registration (should still need setup for integration configs)
    res = client.get("/api/v1/auth/setup-status")
    assert res.json()["user_exists"] is True
    assert res.json()["needs_setup"] is True
    assert res.json()["setup_completed"] is False

    # 4. Login to get token
    res = client.post("/api/v1/auth/login", data={"username": username, "password": "securepassword"})
    token = res.json()["access_token"]
    headers = {"Authorization": f"Bearer {token}"}

    # 5. Complete onboarding
    res = client.post("/api/v1/auth/onboarding-complete", headers=headers)
    assert res.status_code == 200

    # 6. Final status
    res = client.get("/api/v1/auth/setup-status")
    assert res.json()["user_exists"] is True
    assert res.json()["needs_setup"] is False
    assert res.json()["setup_completed"] is True

def test_registration_lockdown(client):
    """Verify that only one user can register initially and subsequent requests are blocked."""
    # Register first user
    client.post("/api/v1/auth/register", json={
        "username": "first",
        "password": "password",
        "full_name": "First User"
    })

    # Try to register second user
    res = client.post("/api/v1/auth/register", json={
        "username": "second",
        "password": "password",
        "full_name": "Second User"
    })
    assert res.status_code == 400
    assert "Registration is disabled" in res.json()["detail"]

def test_invalid_login_credentials(client):
    """Test login failures with wrong password or non-existent user."""
    # Register a user
    client.post("/api/v1/auth/register", json={
        "username": "validuser",
        "password": "correctpassword"
    })

    # 1. Wrong password
    res = client.post("/api/v1/auth/login", data={"username": "validuser", "password": "wrongpassword"})
    assert res.status_code == 401
    
    # 2. Non-existent user
    res = client.post("/api/v1/auth/login", data={"username": "fakeuser", "password": "anypassword"})
    assert res.status_code == 401

def test_protected_routes_unauthorized(client):
    """Verify that sensitive endpoints strictly require authentication."""
    # Note: Using trailing slashes and valid sub-endpoints
    endpoints = [
        ("GET", "/api/v1/config/"),
        ("GET", "/api/v1/devices/"),
        ("GET", "/api/v1/scans/"),
        ("POST", "/api/v1/scans/"),
        ("GET", "/api/v1/analytics/traffic"),
        ("GET", "/api/v1/topology/"),
    ]
    
    for method, path in endpoints:
        if method == "GET":
            res = client.get(path)
        else:
            res = client.post(path, json={})
        
        assert res.status_code == 401, f"Endpoint {path} with method {method} should be protected (401) but returned {res.status_code}"

def test_user_profile_data(client):
    """Verify that /auth/me returns full user context including region."""
    username = f"user_{uuid.uuid4().hex[:4]}"
    client.post("/api/v1/auth/register", json={
        "username": username,
        "password": "password",
        "full_name": "Full Name",
        "region": "AS"
    })

    # Login
    res = client.post("/api/v1/auth/login", data={"username": username, "password": "password"})
    token = res.json()["access_token"]
    
    # Get profile
    res = client.get("/api/v1/auth/me", headers={"Authorization": f"Bearer {token}"})
    assert res.status_code == 200
    data = res.json()
    assert data["username"] == username
    assert data["full_name"] == "Full Name"
    assert data["region"] == "AS"
    assert data["is_active"] is True
