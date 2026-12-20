import socket
import uuid
from unittest.mock import MagicMock

import pytest
from pydantic import ValidationError

from app.core.db import commit, get_connection
from app.core.notifications import ConnectionManager
from app.models.auth import UserCreate
from app.models.internet_quotas import DeviceQuotaCreate
from app.models.internet_schedules import DeviceBlockScheduleCreate
from app.services.maintenance.scheduler import _has_running_scans
from app.services.scanners.mdns_scanner import MDNSListener


@pytest.mark.asyncio
async def test_ws_broadcast_handles_concurrent_disconnect_without_index_shift():
    mgr = ConnectionManager()

    class FakeWS:
        def __init__(self, fail=False, on_send=None):
            self.fail = fail
            self.on_send = on_send
            self.sent = []

        async def send_text(self, payload):
            if self.on_send:
                self.on_send()
            if self.fail:
                raise RuntimeError("socket closed")
            self.sent.append(payload)

    ws_keep = FakeWS()
    ws_removed_mid_flight = FakeWS()
    ws_fail = FakeWS(fail=True, on_send=lambda: mgr.disconnect(ws_removed_mid_flight))

    mgr.active_connections = [ws_removed_mid_flight, ws_fail, ws_keep]
    await mgr.broadcast({"type": "ping"})

    assert ws_keep in mgr.active_connections
    assert ws_fail not in mgr.active_connections
    assert ws_removed_mid_flight not in mgr.active_connections


def test_schedule_and_quota_and_user_model_validation():
    # Schedules: reject invalid HH:MM and malformed days
    for bad_time in ("99:99", "24:00", "12:60", "9:00"):
        with pytest.raises(ValidationError):
            DeviceBlockScheduleCreate(device_id="d1", start_time=bad_time, end_time="23:00", days="0,1")
    for bad_days in ("0123456", "0,", "7", ""):
        with pytest.raises(ValidationError):
            DeviceBlockScheduleCreate(device_id="d1", start_time="22:00", end_time="06:00", days=bad_days)

    ok_sched = DeviceBlockScheduleCreate(device_id="d1", start_time="22:00", end_time="06:00", days="0,1,2,3,4,5,6")
    assert ok_sched.start_time == "22:00"

    # Quotas: reject <= 0 limit or period
    with pytest.raises(ValidationError):
        DeviceQuotaCreate(device_id="d1", limit_bytes=0, period_hours=24)
    with pytest.raises(ValidationError):
        DeviceQuotaCreate(device_id="d1", limit_bytes=1000, period_hours=0)

    # Users: reject empty username/password
    with pytest.raises(ValidationError):
        UserCreate(username="", password="secret")
    with pytest.raises(ValidationError):
        UserCreate(username="admin", password="")


def test_has_running_scans_detects_queued_scans():
    assert _has_running_scans() is False
    conn = get_connection()
    try:
        conn.execute(
            "INSERT INTO scans (id, target, scan_type, status) VALUES (?, '192.168.1.0/24', 'ping', 'queued')",
            [str(uuid.uuid4())],
        )
        commit(conn)
    finally:
        conn.close()

    assert _has_running_scans() is True


def test_mdns_listener_handles_ipv6_and_binary_txt_records():
    listener = MDNSListener()
    fake_info = MagicMock()
    # Mix 16-byte IPv6 + 4-byte IPv4 + non-UTF8 binary TXT record
    fake_info.addresses = [b"\xfe\x80" + b"\x00" * 13 + b"\x01", socket.inet_aton("192.168.1.55")]
    fake_info.properties = {b"bin": b"\xff\xfe\x00\x01", b"model": b"HomePod"}

    fake_zc = MagicMock()
    fake_zc.get_service_info.return_value = fake_info

    listener.add_service(fake_zc, "_http._tcp.local.", "mydevice._http._tcp.local.")
    assert len(listener.results) == 1
    assert listener.results[0]["ip"] == "192.168.1.55"
    assert listener.results[0]["properties"]["model"] == "HomePod"


def test_ssh_tofu_policy_requires_confirmation_then_persists_known_hosts(tmp_path):
    import paramiko
    from app.routers.ssh import _HostKeyVerificationRequired, _TOFUHostKeyPolicy, _key_fingerprint

    key = paramiko.RSAKey.generate(1024)
    fp = _key_fingerprint(key)
    kh_file = tmp_path / "ssh_known_hosts"
    client_mock = MagicMock()
    client_mock.get_host_keys.return_value = paramiko.HostKeys()

    # Without approval -> raises verification challenge with SHA-256 fingerprint
    policy_unapproved = _TOFUHostKeyPolicy(expected_fingerprint=None, known_hosts_file=kh_file)
    with pytest.raises(_HostKeyVerificationRequired) as exc_info:
        policy_unapproved.missing_host_key(client_mock, "192.168.1.10", key)
    assert exc_info.value.status_kind == "unknown"
    assert exc_info.value.fingerprint == fp
    assert not kh_file.exists()

    # With matching fingerprint approval -> saves to ssh_known_hosts
    policy_approved = _TOFUHostKeyPolicy(expected_fingerprint=fp, known_hosts_file=kh_file)
    policy_approved.missing_host_key(client_mock, "192.168.1.10", key)
    assert kh_file.exists()
    loaded = paramiko.HostKeys(str(kh_file))
    assert "192.168.1.10" in loaded

