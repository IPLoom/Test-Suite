import pytest

def test_traffic_analytics(client, auth_header):
    """Test traffic analytics time-series data."""
    res = client.get("/api/v1/analytics/traffic?range=24h", headers=auth_header)
    assert res.status_code == 200
    data = res.json()
    assert "series" in data
    assert "totals" in data
    assert "download" in data["totals"]

def test_top_devices(client, auth_header):
    """Test top devices analytics."""
    res = client.get("/api/v1/analytics/top-devices?range=24h&limit=5", headers=auth_header)
    assert res.status_code == 200
    assert isinstance(res.json(), list)

def test_usage_details(client, auth_header):
    """Test usage details paginated endpoint."""
    res = client.get("/api/v1/analytics/usage-details?range=24h&page=1&limit=10", headers=auth_header)
    assert res.status_code == 200
    assert "items" in res.json()
    assert "total" in res.json()

def test_device_distribution(client, auth_header):
    """Test device distribution (vendor/type) analytics."""
    res = client.get("/api/v1/analytics/distribution", headers=auth_header)
    assert res.status_code == 200
    assert "vendors" in res.json()
    assert "types" in res.json()

def test_traffic_heatmap(client, auth_header):
    """Test traffic heatmap series."""
    res = client.get("/api/v1/analytics/heatmap?range=24h", headers=auth_header)
    assert res.status_code == 200
    assert isinstance(res.json(), list)
    if len(res.json()) > 0:
        assert "name" in res.json()[0]
        assert "data" in res.json()[0]

def test_analytics_summary(client, auth_header):
    """Test consolidated analytics summary."""
    res = client.get("/api/v1/analytics/summary", headers=auth_header)
    assert res.status_code == 200
    assert "traffic" in res.json()
    assert "dns" in res.json()
