"""Unit tests for Wi-Fi Signal Mapping matching, insights, and session comparison."""

import importlib.util
from pathlib import Path

MODULE_PATH = (
    Path(__file__).resolve().parents[3]
    / "IPLoom-Home-Network-Management-System"
    / "backend"
    / "app"
    / "services"
    / "wifi_map.py"
)
_spec = importlib.util.spec_from_file_location("wifi_map_service", MODULE_PATH)
_mod = importlib.util.module_from_spec(_spec)
assert _spec and _spec.loader
_spec.loader.exec_module(_mod)

compare_sessions = _mod.compare_sessions
compute_insights = _mod.compute_insights
extract_image_dimensions = _mod.extract_image_dimensions
is_router_like_device = _mod.is_router_like_device
match_bssid_to_ap = _mod.match_bssid_to_ap
normalize_mac = _mod.normalize_mac


def test_normalize_mac():
    assert normalize_mac("AA-BB-CC-DD-EE-0F") == "aa:bb:cc:dd:ee:0f"
    assert normalize_mac("aabbccddeeff") == "aa:bb:cc:dd:ee:ff"
    assert normalize_mac(None) is None


def test_match_bssid_three_tier():
    aps = [
        {
            "id": "ap-living",
            "name": "Living Room AP",
            "device_mac": "aa:bb:cc:dd:ee:01",
            "bssids": ["aa:bb:cc:dd:ee:02"],
            "ssids": ["HomeNet"],
            "confirmed": True,
        },
        {
            "id": "ap-unconfirmed",
            "name": "Old AP",
            "device_mac": "11:22:33:44:55:01",
            "bssids": [],
            "ssids": [],
            "confirmed": False,
        },
    ]

    assert match_bssid_to_ap("AA-BB-CC-DD-EE-02", "Other", aps) == ("ap-living", True, "exact")
    assert match_bssid_to_ap("aa:bb:cc:dd:ee:05", "Other", aps) == ("ap-living", True, "prefix")
    assert match_bssid_to_ap("99:88:77:66:55:44", "HomeNet", aps) == ("ap-living", True, "ssid")
    assert match_bssid_to_ap("99:88:77:66:55:44", "NeighborWiFi", aps) == (None, False, "none")
    assert match_bssid_to_ap("11:22:33:44:55:01", "Other", aps) == (None, False, "none")


def test_is_router_like_device():
    assert is_router_like_device("router", "Main", None, None, None, None) is True
    assert is_router_like_device("phone", "iPhone", None, "Apple", None, None) is False
    assert is_router_like_device("unknown", "Node", None, None, None, '{"role": "mesh"}') is True


def test_compute_insights_dead_zone_and_sticky():
    aps = [
        {"id": "ap-1", "name": "Main AP", "x": 0.1, "y": 0.5, "confirmed": True},
        {"id": "ap-2", "name": "Study AP", "x": 0.9, "y": 0.5, "confirmed": True},
    ]
    pins = [
        {"device_id": "tv-1", "name": "Living TV", "x": 0.85, "y": 0.52},
    ]
    samples = [
        {
            "id": "s1",
            "x": 0.82,
            "y": 0.50,
            "ap_id": "ap-1",
            "band": "2.4GHz",
            "rssi_avg": -79.0,
            "rssi_min": -84,
            "rssi_max": -74,
            "link_speed_mbps": 72,
            "latency_ms": 28.0,
            "jitter_ms": 24.0,
            "is_known_ap": True,
        }
    ]
    result = compute_insights(samples, aps, pins)
    s = result["summary"]
    assert s["dead_zone_count"] == 1
    assert s["unstable_count"] == 1
    assert s["band_fallback_count"] == 1
    assert s["sticky_count"] == 1
    assert result["dead_zones"][0]["nearby_devices"][0]["device_id"] == "tv-1"


def test_compare_sessions_improvement():
    a = [{"x": 0.5, "y": 0.5, "rssi_avg": -78.0}]
    b = [{"x": 0.5, "y": 0.5, "rssi_avg": -60.0}]
    diff = compare_sessions(a, b, grid_size=4)
    assert diff["avg_delta_db"] == 18.0
    assert diff["improved_cells"] == 16
    assert diff["regressed_cells"] == 0


def test_extract_png_dimensions():
    # Minimal 24-byte PNG header with width=1280, height=720
    header = (
        b"\x89PNG\r\n\x1a\n"
        + b"\x00\x00\x00\rIHDR"
        + (1280).to_bytes(4, "big")
        + (720).to_bytes(4, "big")
    )
    assert extract_image_dimensions(header, ".png") == (1280, 720)
