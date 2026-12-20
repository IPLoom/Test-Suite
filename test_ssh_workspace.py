import io

import paramiko

from app.core.db import get_connection, commit
from app.routers.ssh import _resolve_credentials

API = "/api/v1/ssh"


def _pem(passphrase=None):
    buf = io.StringIO()
    paramiko.RSAKey.generate(2048).write_private_key(buf, password=passphrase)
    return buf.getvalue()


def test_ssh_routes_require_auth(client):
    assert client.get(f"{API}/keys").status_code in (401, 403)
    assert client.get(f"{API}/candidates").status_code in (401, 403)


def test_key_vault_never_leaks_secrets_and_encrypts_at_rest(client, auth_header):
    pem = _pem("hunter2")
    r = client.post(f"{API}/keys", json={"name": "k1", "private_key": pem, "passphrase": "hunter2"}, headers=auth_header)
    assert r.status_code == 200, r.text
    key_id = r.json()["id"]

    listing = client.get(f"{API}/keys", headers=auth_header).json()
    assert listing[0]["has_passphrase"] is True
    assert "PRIVATE KEY" not in str(listing) and "hunter2" not in str(listing)

    conn = get_connection()
    try:
        raw = conn.execute("SELECT private_key_enc, passphrase_enc FROM ssh_keys WHERE id = ?", [key_id]).fetchone()
    finally:
        conn.close()
    assert "PRIVATE KEY" not in raw[0] and "hunter2" not in raw[1]

    # decrypts server-side into a usable pkey
    pk = _resolve_credentials("10.0.0.5", 22, {"username": "pi", "key_id": key_id})["pkey"]
    assert isinstance(pk, paramiko.PKey)


def test_invalid_key_rejected(client, auth_header):
    r = client.post(f"{API}/keys", json={"name": "bad", "private_key": "not a key"}, headers=auth_header)
    assert r.status_code == 400


def test_profile_password_roundtrip_and_key_in_use_guard(client, auth_header):
    r = client.put(f"{API}/profiles", json={"ip": "10.0.0.5", "port": 22, "username": "pi", "auth_type": "password", "password": "s3cret"}, headers=auth_header)
    assert r.status_code == 200
    profiles = client.get(f"{API}/profiles", headers=auth_header).json()
    assert profiles[0]["has_password"] is True and "s3cret" not in str(profiles)

    creds = _resolve_credentials("10.0.0.5", 22, {"profile_id": r.json()["id"]})
    assert creds["username"] == "pi" and creds["password"] == "s3cret"

    key_id = client.post(f"{API}/keys", json={"name": "k", "private_key": _pem()}, headers=auth_header).json()["id"]
    client.put(f"{API}/profiles", json={"ip": "10.0.0.6", "port": 22, "username": "root", "auth_type": "key", "key_id": key_id}, headers=auth_header)
    assert client.delete(f"{API}/keys/{key_id}", headers=auth_header).status_code == 409


def test_candidates_include_ssh_port_devices_and_profiles(client, auth_header):
    conn = get_connection()
    try:
        conn.execute("INSERT INTO devices (id, ip, name, status, open_ports) VALUES ('d1','10.0.0.5','pi','online','[{\"port\":22,\"service\":\"ssh\"}]')")
        conn.execute("INSERT INTO devices (id, ip, name, status, open_ports) VALUES ('d2','10.0.0.9','tv','online','[{\"port\":80}]')")
        commit()
    finally:
        conn.close()
    ips = [c["ip"] for c in client.get(f"{API}/candidates", headers=auth_header).json()]
    assert ips == ["10.0.0.5"]


def test_ssh_snippets_crud(client, auth_header):
    r = client.post(f"{API}/snippets", json={"name": "Disk", "command": "df -h"}, headers=auth_header)
    assert r.status_code == 200
    sid = r.json()["id"]
    items = client.get(f"{API}/snippets", headers=auth_header).json()
    assert any(s["id"] == sid and s["command"] == "df -h" for s in items)
    assert client.delete(f"{API}/snippets/{sid}", headers=auth_header).status_code == 200
    assert all(s["id"] != sid for s in client.get(f"{API}/snippets", headers=auth_header).json())


def test_candidates_pagination_and_search(client, auth_header):
    conn = get_connection()
    try:
        for i in range(1, 6):
            conn.execute(
                "INSERT INTO devices (id, ip, name, status, open_ports) VALUES (?, ?, ?, 'online', '[{\"port\":22,\"service\":\"ssh\"}]')",
                [f"ssh-d{i}", f"192.168.0.{10 + i}", f"host-{i}"],
            )
        commit()
    finally:
        conn.close()

    res = client.get(f"{API}/candidates?page=1&limit=2", headers=auth_header).json()
    assert res["total"] == 5
    assert res["total_pages"] == 3
    assert len(res["items"]) == 2

    res2 = client.get(f"{API}/candidates?page=3&limit=2", headers=auth_header).json()
    assert len(res2["items"]) == 1

    filtered = client.get(f"{API}/candidates?page=1&limit=10&search=host-4", headers=auth_header).json()
    assert filtered["total"] == 1
    assert filtered["items"][0]["ip"] == "192.168.0.14"


def test_candidates_deduplicate_same_ip_port(client, auth_header):
    conn = get_connection()
    try:
        conn.execute("INSERT INTO devices (id, ip, name, status, open_ports) VALUES ('dup-off','192.168.0.50','old-box','offline','[{\"port\":22}]')")
        conn.execute("INSERT INTO devices (id, ip, name, status, open_ports) VALUES ('dup-on','192.168.0.50','new-box','online','[{\"port\":22}]')")
        commit()
    finally:
        conn.close()

    items = client.get(f"{API}/candidates", headers=auth_header).json()
    matching = [c for c in items if c["ip"] == "192.168.0.50"]
    assert len(matching) == 1
    assert matching[0]["name"] == "new-box"
