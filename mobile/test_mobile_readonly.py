"""Read-only API contract and data-availability tests for the IPLoom Mobile App.

Runs in two modes with zero code changes:
1. Local isolated DuckDB mode (default):
       pytest test_mobile_readonly.py -q
   Uses the ``client`` and ``auth_header`` fixtures from ``conftest.py``.

2. Live production read-only mode (when ``BASE_URL`` is set in env or ``.env``):
       BASE_URL=http://<host>:8000 USERNAME=<user> PASSWORD=<pass> pytest test_mobile_readonly.py -v -s
   or with a pre-issued token:
       BASE_URL=http://<host>:8000 AUTH_TOKEN=<jwt> pytest test_mobile_readonly.py -v -s

Safety guarantee:
- Only ``GET`` requests are issued against API resources.
- The single ``POST`` allowed is ``/api/v1/auth/login`` when ``AUTH_TOKEN`` is absent.
- Zero create/update/delete/scan/probe/prune/compact mutations are ever called.
"""

from __future__ import annotations

import os
from pathlib import Path
from typing import Any

import httpx
import pytest


def _load_dotenv_defaults() -> None:
    """Load simple KEY=VALUE pairs from Test-Suite/.env without overriding env vars."""
    env_file = Path(__file__).resolve().parent.parent / ".env"
    if not env_file.is_file():
        return
    for raw_line in env_file.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        os.environ.setdefault(key.strip(), value.strip().strip('"').strip("'"))


_load_dotenv_defaults()

LIVE_BASE_URL = os.environ.get("BASE_URL", "").strip().rstrip("/")
LIVE_AUTH_TOKEN = os.environ.get("AUTH_TOKEN", "").strip()
LIVE_USERNAME = os.environ.get("USERNAME", "").strip()
LIVE_PASSWORD = os.environ.get("PASSWORD", "")
IS_LIVE_PROD = bool(LIVE_BASE_URL)


def _normalize_api_base(base_url: str) -> str:
    cleaned = base_url.rstrip("/")
    return cleaned if cleaned.endswith("/api/v1") else f"{cleaned}/api/v1"


def _extract_items(payload: Any) -> list[Any] | None:
    if isinstance(payload, list):
        return payload
    if isinstance(payload, dict):
        for key in ("items", "devices", "apps", "anomalies", "series", "rows", "samples", "suggestions", "history"):
            val = payload.get(key)
            if isinstance(val, list):
                return val
    return None


@pytest.fixture(scope="module")
def _live_session() -> tuple[httpx.Client, dict[str, str]] | None:
    if not IS_LIVE_PROD:
        return None
    timeout = httpx.Timeout(20.0, connect=10.0)
    http = httpx.Client(base_url=_normalize_api_base(LIVE_BASE_URL), timeout=timeout, follow_redirects=True)
    if LIVE_AUTH_TOKEN:
        return http, {"Authorization": f"Bearer {LIVE_AUTH_TOKEN}"}
    if not LIVE_USERNAME or not LIVE_PASSWORD:
        http.close()
        pytest.fail("Live mode requires AUTH_TOKEN or both USERNAME and PASSWORD when BASE_URL is set.")
    resp = http.post(
        "/auth/login",
        data={"username": LIVE_USERNAME, "password": LIVE_PASSWORD, "grant_type": "password"},
    )
    if resp.status_code != 200:
        http.close()
        pytest.fail(f"Login failed against {LIVE_BASE_URL}: HTTP {resp.status_code} {resp.text[:200]}")
    token = resp.json()["access_token"]
    return http, {"Authorization": f"Bearer {token}"}


@pytest.fixture
def ro_client(request):
    """Unified read-only client returning (http_client, headers, path_prefix)."""
    if IS_LIVE_PROD:
        http, headers = request.getfixturevalue("_live_session")
        return http, headers, ""
    client = request.getfixturevalue("client")
    headers = request.getfixturevalue("auth_header")
    return client, headers, "/api/v1"


@pytest.fixture
def first_device_id(ro_client) -> str | None:
    http, headers, prefix = ro_client
    resp = http.get(f"{prefix}/devices/?limit=5&page=1", headers=headers)
    if resp.status_code != 200:
        return None
    items = _extract_items(resp.json()) or []
    for item in items:
        if isinstance(item, dict) and item.get("id"):
            return str(item["id"])
    return None


def _ro_get(ro_client, path: str, expected_statuses: tuple[int, ...] = (200,)) -> httpx.Response:
    http, headers, prefix = ro_client
    resp = http.get(f"{prefix}{path}", headers=headers)
    assert resp.status_code in expected_statuses, (
        f"GET {path} returned HTTP {resp.status_code} (expected {expected_statuses}): {resp.text[:240]}"
    )
    return resp


# ---------------------------------------------------------------------------
# Auth & Notifications
# ---------------------------------------------------------------------------

def test_ro_auth_me(ro_client):
    data = _ro_get(ro_client, "/auth/me").json()
    assert isinstance(data, dict)
    assert "username" in data or "id" in data


def test_ro_auth_unauthenticated_rejected(ro_client):
    http, _, prefix = ro_client
    resp = http.get(f"{prefix}/analytics/summary")
    assert resp.status_code in (401, 403), f"Expected 401/403 without token, got {resp.status_code}"


def test_ro_notifications(ro_client):
    items = _ro_get(ro_client, "/notifications/?limit=50").json()
    assert isinstance(items, (list, dict))
    unread = _ro_get(ro_client, "/notifications/unread-count").json()
    assert isinstance(unread, dict)
    assert "count" in unread


# ---------------------------------------------------------------------------
# Core Dashboard & Analytics (Mobile Home + Stats tabs)
# ---------------------------------------------------------------------------

CORE_ANALYTICS_GET_ENDPOINTS = [
    ("/analytics/summary", dict),
    ("/analytics/traffic?range=24h", dict),
    ("/analytics/distribution", dict),
    ("/analytics/top-devices?range=24h&limit=10", (list, dict)),
    ("/analytics/category-usage?range=24h", (list, dict)),
    ("/analytics/dns/stats?range=24h", dict),
    ("/analytics/dns/traffic?range=24h", (list, dict)),
    ("/analytics/dns/top-domains?range=24h&limit=10", (list, dict)),
    ("/analytics/dns/top-clients?range=24h&limit=10", (list, dict)),
    ("/analytics/dns/query-types?range=24h", (list, dict)),
    ("/analytics/dns/risky-devices?range=24h&limit=10", (list, dict)),
    ("/analytics/dns/root-domains?range=24h&limit=10", (list, dict)),
    ("/analytics/dns/apps?range=24h&limit=10&tz_offset=0", dict),
    ("/analytics/dns/health?range=24h", dict),
    ("/analytics/dns/new-domains?range=24h&limit=10", (list, dict)),
    ("/analytics/dns/anomalies?range=24h", dict),
    ("/analytics/dns/logs?limit=25", (list, dict)),
    ("/analytics/heatmap?range=7d&tz_offset=0&include_baseline=true", dict),
    ("/analytics/dns/heatmap?range=7d&tz_offset=0&include_baseline=true", dict),
    ("/analytics/status/heatmap?range=7d&tz_offset=0&include_baseline=true", dict),
]


@pytest.mark.parametrize("path,expected_type", CORE_ANALYTICS_GET_ENDPOINTS)
def test_ro_analytics_endpoints(ro_client, path, expected_type):
    data = _ro_get(ro_client, path).json()
    assert isinstance(data, expected_type), f"GET {path} returned {type(data).__name__}"


def test_ro_summary_contract(ro_client):
    """Verify NetworkSummary keys expected by Mobile-App lib/models/summary.dart."""
    data = _ro_get(ro_client, "/analytics/summary").json()
    assert isinstance(data, dict)
    for key in ("devices", "dns", "traffic"):
        assert key in data, f"/analytics/summary missing '{key}' (got keys: {list(data.keys())})"


def test_ro_dns_root_domains_key_consistency(ro_client):
    """Flag key shape used by TabbedTopActivityCard ('etld1') vs other widgets ('root_domain')."""
    data = _ro_get(ro_client, "/analytics/dns/root-domains?range=7d&limit=5").json()
    items = _extract_items(data) or []
    if not items:
        pytest.skip("No root-domain DNS rows available in this environment")
    sample = items[0]
    assert isinstance(sample, dict)
    assert "etld1" in sample or "root_domain" in sample, (
        f"Unexpected root-domains item keys: {list(sample.keys())}"
    )


def test_ro_dns_apps_key_consistency(ro_client):
    """Flag key shape used by TabbedTopActivityCard ('name'/'clients') vs DnsAppsAnomaliesTab ('app')."""
    data = _ro_get(ro_client, "/analytics/dns/apps?range=7d&limit=5&tz_offset=0").json()
    items = _extract_items(data) or []
    if not items:
        pytest.skip("No DNS app rows available in this environment")
    sample = items[0]
    assert isinstance(sample, dict)
    assert "app" in sample or "name" in sample, (
        f"Unexpected dns/apps item keys: {list(sample.keys())}"
    )


# ---------------------------------------------------------------------------
# Security, WAN, Status Page & Monitors
# ---------------------------------------------------------------------------

SECURITY_AND_WAN_GET_ENDPOINTS = [
    ("/analytics/security/score", dict),
    ("/analytics/security/exposures", (dict, list)),
    ("/analytics/security/unapproved?page=1&limit=20", (dict, list)),
    ("/wan/status", dict),
    ("/wan/history?range=24h&limit=300", (dict, list)),
    ("/wan/speedtests?limit=10", (dict, list)),
    ("/wan/config", dict),
    ("/status-page", dict),
    ("/status-page/config", dict),
    ("/monitors/", (list, dict)),
]


@pytest.mark.parametrize("path,expected_type", SECURITY_AND_WAN_GET_ENDPOINTS)
def test_ro_security_and_wan_endpoints(ro_client, path, expected_type):
    data = _ro_get(ro_client, path).json()
    assert isinstance(data, expected_type), f"GET {path} returned {type(data).__name__}"


def test_ro_security_score_contract(ro_client):
    data = _ro_get(ro_client, "/analytics/security/score").json()
    assert "score" in data and "grade" in data


# ---------------------------------------------------------------------------
# Devices, Lifecycle, Merge Suggestions, IPAM, Groups & Topology
# ---------------------------------------------------------------------------

DEVICES_AND_TOPOLOGY_GET_ENDPOINTS = [
    ("/devices/?limit=50&page=1", dict),
    ("/devices/lifecycle", (list, dict)),
    ("/devices/merge-suggestions", (list, dict)),
    ("/devices/ipam", (list, dict)),
    ("/groups/", (list, dict)),
    ("/topology/", dict),
]


@pytest.mark.parametrize("path,expected_type", DEVICES_AND_TOPOLOGY_GET_ENDPOINTS)
def test_ro_devices_and_topology_endpoints(ro_client, path, expected_type):
    data = _ro_get(ro_client, path).json()
    assert isinstance(data, expected_type), f"GET {path} returned {type(data).__name__}"


def test_ro_device_detail_endpoints(ro_client, first_device_id):
    if not first_device_id:
        pytest.skip("No devices present in database; skipping per-device read-only checks")

    checks = [
        f"/devices/{first_device_id}",
        f"/devices/{first_device_id}/access-status",
        f"/devices/{first_device_id}/upstream-history?limit=30",
        f"/events/device/{first_device_id}?limit=20",
        f"/analytics/dns/stats/{first_device_id}",
        f"/analytics/dns/logs/{first_device_id}?limit=20",
        f"/internet-schedules/devices/{first_device_id}/schedules",
        f"/internet-quotas/devices/{first_device_id}",
    ]
    for path in checks:
        # Quota endpoint may return 404 when no quota is configured for the device
        expected = (200, 404) if "internet-quotas" in path else (200,)
        resp = _ro_get(ro_client, path, expected_statuses=expected)
        if resp.status_code == 200:
            assert resp.json() is not None


def test_ro_device_compare_endpoint(ro_client, first_device_id):
    if not first_device_id:
        pytest.skip("No devices present in database; skipping /analytics/compare check")
    resp = _ro_get(
        ro_client,
        f"/analytics/compare?device_ids={first_device_id}&metric=traffic&range=24h",
        expected_statuses=(200, 400),
    )
    if resp.status_code == 200:
        assert isinstance(resp.json(), (dict, list))


# ---------------------------------------------------------------------------
# Logs, Events, Scans, MQTT, Integrations, SSH & System Config
# ---------------------------------------------------------------------------

OPS_AND_INTEGRATIONS_GET_ENDPOINTS = [
    ("/logs/?limit=25&page=1", (dict, list)),
    ("/events/?limit=25&offset=0", (list, dict)),
    ("/task-events/?limit=25", (list, dict)),
    ("/scans/?limit=25", (list, dict)),
    ("/mqtt/status", dict),
    ("/mqtt/messages?limit=25", (list, dict)),
    ("/integrations/openwrt/config", dict),
    ("/integrations/openwrt/data", (dict, list)),
    ("/integrations/deco/config", dict),
    ("/integrations/deco/data", (dict, list)),
    ("/integrations/adguard/config", dict),
    ("/integrations/adguard/data", (dict, list)),
    ("/integrations/pihole/config", dict),
    ("/integrations/pihole/data", (dict, list)),
    ("/integrations/tailscale/config", dict),
    ("/integrations/tailscale/devices", (dict, list)),
    ("/ssh/profiles", (list, dict)),
    ("/ssh/keys", (list, dict)),
    ("/ssh/candidates", (list, dict)),
    ("/ssh/snippets", (list, dict)),
    ("/config/", (list, dict)),
    ("/system/storage", dict),
    ("/api-keys/", (list, dict)),
]


@pytest.mark.parametrize("path,expected_type", OPS_AND_INTEGRATIONS_GET_ENDPOINTS)
def test_ro_ops_and_integrations_endpoints(ro_client, path, expected_type):
    # Unconfigured integrations may validly return 200 (empty/disabled) or 404/503
    is_integration_data = path.startswith("/integrations/") and not path.endswith("/config")
    expected = (200, 404, 503) if is_integration_data else (200,)
    resp = _ro_get(ro_client, path, expected_statuses=expected)
    if resp.status_code == 200:
        data = resp.json()
        assert isinstance(data, expected_type), f"GET {path} returned {type(data).__name__}"
