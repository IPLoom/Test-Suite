"""Unit and safety tests for SSH-based OpenWrt provisioning (dry-run, apply, rollback, TOFU)."""

import json
from unittest.mock import MagicMock, patch

import pytest

from app.routers.ssh import _HostKeyVerificationRequired
from app.services.integrations import openwrt_provision as prov

API = "/api/v1/integrations/openwrt/provision"


class _FakeChannel:
    def __init__(self, rc: int):
        self._rc = rc

    def recv_exit_status(self) -> int:
        return self._rc


class _FakeStream:
    def __init__(self, text: str, rc: int = 0):
        self._text = text
        self.channel = _FakeChannel(rc)

    def read(self) -> bytes:
        return self._text.encode("utf-8")

    def close(self):
        pass


class _FakeRouter:
    """Stateful fake OpenWrt router responding to SSH exec_command calls."""

    def __init__(
        self,
        pkg_mgr="opkg",
        installed=None,
        nlbw_enabled=False,
        nlbw_running=False,
        ct_live="0",
        ct_file="",
        acl_files=None,
        rpcd_running=True,
        free_kb=16384,
        fail_rpcd_restart=False,
        fail_acl_write=False,
    ):
        self.pkg_mgr = pkg_mgr
        self.installed = set(installed or [])
        self.nlbw_enabled = nlbw_enabled
        self.nlbw_running = nlbw_running
        self.ct_live = ct_live
        self.ct_file = ct_file
        self.acl_files = dict(acl_files or {})
        self.rpcd_running = rpcd_running
        self.free_kb = free_kb
        self.fail_rpcd_restart = fail_rpcd_restart
        self.fail_acl_write = fail_acl_write
        self.commands: list[str] = []
        self.closed = False

    def exec_command(self, cmd: str, timeout: int = 30):
        self.commands.append(cmd)
        if "ubus call system board" in cmd:
            board = json.dumps({
                "hostname": "openwrt-test",
                "model": "GL-MT6000",
                "system": "ARMv8",
                "release": {"description": "OpenWrt 23.05.5", "target": "mediatek/filogic"},
            })
            return _FakeStream(""), _FakeStream(board, 0), _FakeStream("")
        if "command -v opkg" in cmd:
            return _FakeStream(""), _FakeStream("", 0 if self.pkg_mgr == "opkg" else 1), _FakeStream("")
        if "command -v apk" in cmd:
            return _FakeStream(""), _FakeStream("", 0 if self.pkg_mgr == "apk" else 1), _FakeStream("")
        if "df -k /overlay" in cmd or "df -k /" in cmd:
            return _FakeStream(""), _FakeStream(f"/dev/ubi0_1 65536 49152 {self.free_kb} 75% /overlay", 0), _FakeStream("")
        if cmd.startswith("opkg status "):
            pkg = cmd.split()[2].strip("'\"")
            if pkg in self.installed:
                return _FakeStream(""), _FakeStream(f"Package: {pkg}\nStatus: install ok installed", 0), _FakeStream("")
            return _FakeStream(""), _FakeStream("", 1), _FakeStream("")
        if cmd.startswith("apk info -e "):
            pkg = cmd.split()[3].strip("'\"")
            if pkg in self.installed:
                return _FakeStream(""), _FakeStream(pkg, 0), _FakeStream("")
            return _FakeStream(""), _FakeStream("", 1), _FakeStream("")
        if cmd == "/etc/init.d/nlbwmon enabled >/dev/null 2>&1":
            return _FakeStream(""), _FakeStream("", 0 if self.nlbw_enabled else 1), _FakeStream("")
        if cmd == "/etc/init.d/nlbwmon running >/dev/null 2>&1":
            return _FakeStream(""), _FakeStream("", 0 if self.nlbw_running else 1), _FakeStream("")
        if cmd == "/etc/init.d/rpcd running >/dev/null 2>&1":
            return _FakeStream(""), _FakeStream("", 0 if self.rpcd_running else 1), _FakeStream("")
        if "sysctl -n net.netfilter.nf_conntrack_acct" in cmd:
            return _FakeStream(""), _FakeStream(self.ct_live, 0), _FakeStream("")
        if f"cat {prov.SYSCTL_PATH}" in cmd:
            return _FakeStream(""), _FakeStream(self.ct_file, 0 if self.ct_file else 1), _FakeStream("")
        if cmd.startswith("cat "):
            path = cmd.split()[1].strip("'\"")
            if path in self.acl_files:
                return _FakeStream(""), _FakeStream(self.acl_files[path], 0), _FakeStream("")
            return _FakeStream(""), _FakeStream("", 1), _FakeStream("")
        if cmd in ("opkg update", "apk update"):
            return _FakeStream(""), _FakeStream("Updated package index", 0), _FakeStream("")
        if cmd.startswith("opkg install "):
            for tok in cmd.split()[2:]:
                self.installed.add(tok.strip("'\""))
            return _FakeStream(""), _FakeStream("Installed OK", 0), _FakeStream("")
        if cmd.startswith("apk add "):
            for tok in cmd.split()[2:]:
                self.installed.add(tok.strip("'\""))
            return _FakeStream(""), _FakeStream("Installed OK", 0), _FakeStream("")
        if "/etc/init.d/nlbwmon enable && /etc/init.d/nlbwmon" in cmd:
            self.nlbw_enabled = True
            self.nlbw_running = True
            return _FakeStream(""), _FakeStream("", 0), _FakeStream("")
        if "sysctl -w net.netfilter.nf_conntrack_acct=1" in cmd:
            self.ct_live = "1"
            self.ct_file = "net.netfilter.nf_conntrack_acct=1\n"
            return _FakeStream(""), _FakeStream("net.netfilter.nf_conntrack_acct = 1", 0), _FakeStream("")
        if f"mv {prov.ACL_PATH}.tmp {prov.ACL_PATH}" in cmd or f"'{prov.ACL_PATH}'" in cmd and "IPLOOM_EOF" in cmd:
            if self.fail_acl_write:
                return _FakeStream(""), _FakeStream("", 1), _FakeStream("jsonfilter: parse error")
            self.acl_files[prov.ACL_PATH] = json.dumps(prov.IPLOOM_ACL_CONTENT)
            return _FakeStream(""), _FakeStream("", 0), _FakeStream("")
        if cmd.startswith("rm -f "):
            return _FakeStream(""), _FakeStream("", 0), _FakeStream("")
        if cmd == "/etc/init.d/rpcd restart":
            if self.fail_rpcd_restart:
                return _FakeStream(""), _FakeStream("", 1), _FakeStream("rpcd failed")
            self.rpcd_running = True
            return _FakeStream(""), _FakeStream("", 0), _FakeStream("")
        if "Rolled back" in cmd or f"rm -f {prov.ACL_PATH}" in cmd:
            self.acl_files.pop(prov.ACL_PATH, None)
            self.rpcd_running = True
            return _FakeStream(""), _FakeStream("", 0), _FakeStream("")
        return _FakeStream(""), _FakeStream("", 0), _FakeStream("")

    def close(self):
        self.closed = True


def _is_mutating(cmd: str) -> bool:
    markers = (
        "opkg update",
        "opkg install",
        "opkg upgrade",
        "apk update",
        "apk add",
        "apk upgrade",
        "sysctl -w",
        "enable &&",
        "restart",
        "IPLOOM_EOF",
        "rm -f",
        "mv ",
    )
    return any(m in cmd for m in markers)


def test_input_validation_rejects_bad_inputs():
    with pytest.raises(ValueError):
        prov.provision_openwrt_router(host="bad host; rm -rf /", username="root", password="pw")
    with pytest.raises(ValueError):
        prov.provision_openwrt_router(host="192.168.1.1", port=99999, username="root", password="pw")
    with pytest.raises(ValueError):
        prov.provision_openwrt_router(host="192.168.1.1", username="root", password="pw", mode="nuke")
    with pytest.raises(ValueError):
        prov.provision_openwrt_router(host="192.168.1.1", username="root")


def test_empty_password_is_allowed_for_default_openwrt():
    fake = _FakeRouter()
    with patch.object(prov, "_connect_ssh", return_value=fake):
        res = prov.provision_openwrt_router(host="192.168.1.1", username="root", password="", mode="dry_run")
    assert res["status"] == "ok"


def test_dry_run_fresh_router_makes_zero_mutations():
    fake = _FakeRouter()
    with patch.object(prov, "_connect_ssh", return_value=fake):
        res = prov.provision_openwrt_router(host="192.168.1.1", username="root", password="pw", mode="dry_run")

    assert res["status"] == "ok"
    assert res["mode"] == "dry_run"
    assert res["changes_needed"] > 0
    assert res["router"]["pkg_manager"] == "opkg"
    assert not any(_is_mutating(c) for c in fake.commands), f"Mutating command ran in dry_run: {fake.commands}"
    assert all("upgrade" not in c for c in res["commands_preview"])
    assert fake.closed is True


def test_apply_fresh_router_provisions_idempotently_and_never_touches_luci_base():
    fake = _FakeRouter()
    with patch.object(prov, "_connect_ssh", return_value=fake):
        res = prov.provision_openwrt_router(host="192.168.1.1", username="root", password="pw", mode="apply")

    assert res["status"] == "ok"
    assert res["changes_needed"] == 0
    assert {"nlbwmon", "rpcd-mod-file", "conntrack"}.issubset(fake.installed)
    assert fake.nlbw_enabled and fake.nlbw_running
    assert fake.ct_live == "1"
    assert prov.ACL_PATH in fake.acl_files
    assert prov.LEGACY_ACL_PATH not in fake.acl_files
    assert not any("upgrade" in c for c in fake.commands)

    # Re-run apply: must be strictly idempotent (zero mutating commands)
    fake.commands.clear()
    with patch.object(prov, "_connect_ssh", return_value=fake):
        res2 = prov.provision_openwrt_router(host="192.168.1.1", username="root", password="pw", mode="apply")

    assert res2["status"] == "ok"
    assert res2["changes_needed"] == 0
    assert res2["logs"] == []
    assert not any(_is_mutating(c) for c in fake.commands)


def test_legacy_luci_base_acl_is_recognized():
    legacy = json.dumps(prov.IPLOOM_ACL_CONTENT)
    fake = _FakeRouter(
        installed={"nlbwmon", "rpcd-mod-file", "conntrack"},
        nlbw_enabled=True,
        nlbw_running=True,
        ct_live="1",
        ct_file="net.netfilter.nf_conntrack_acct=1\n",
        acl_files={prov.LEGACY_ACL_PATH: legacy},
    )
    with patch.object(prov, "_connect_ssh", return_value=fake):
        res = prov.provision_openwrt_router(host="192.168.1.1", username="root", password="pw", mode="dry_run")

    assert res["status"] == "ok"
    assert res["changes_needed"] == 0
    acl_chk = next(c for c in res["checks"] if c["id"] == "rpcd_acl")
    assert acl_chk["status"] == "ok"
    assert prov.LEGACY_ACL_PATH in acl_chk["detail"]


def test_apk_package_manager_and_low_flash_warning():
    fake = _FakeRouter(pkg_mgr="apk", free_kb=512)
    with patch.object(prov, "_connect_ssh", return_value=fake):
        res = prov.provision_openwrt_router(host="192.168.1.1", username="root", password="pw", mode="dry_run")

    assert res["router"]["pkg_manager"] == "apk"
    assert any(c.startswith("apk add ") for c in res["commands_preview"])
    flash_chk = next(c for c in res["checks"] if c["id"] == "flash_space")
    assert flash_chk["status"] == "warning"


def test_rpcd_restart_failure_rolls_back_acl():
    fake = _FakeRouter(
        installed={"nlbwmon", "rpcd-mod-file", "conntrack"},
        nlbw_enabled=True,
        nlbw_running=True,
        ct_live="1",
        ct_file="net.netfilter.nf_conntrack_acct=1\n",
        fail_rpcd_restart=True,
    )
    with patch.object(prov, "_connect_ssh", return_value=fake):
        res = prov.provision_openwrt_router(host="192.168.1.1", username="root", password="pw", mode="apply")

    assert res["status"] == "error"
    assert prov.ACL_PATH not in fake.acl_files
    assert any("Rolled back" in log["output"] for log in res["logs"])


def test_acl_validation_failure_cleans_up_tmp_file():
    fake = _FakeRouter(
        installed={"nlbwmon", "rpcd-mod-file", "conntrack"},
        nlbw_enabled=True,
        nlbw_running=True,
        ct_live="1",
        ct_file="net.netfilter.nf_conntrack_acct=1\n",
        fail_acl_write=True,
    )
    with patch.object(prov, "_connect_ssh", return_value=fake):
        res = prov.provision_openwrt_router(host="192.168.1.1", username="root", password="pw", mode="apply")

    assert res["status"] == "error"
    assert any(c == f"rm -f {prov.ACL_PATH}.tmp" for c in fake.commands)


def test_host_key_verification_required_returned():
    err = _HostKeyVerificationRequired("unknown", "192.168.1.1", "ssh-ed25519", "SHA256:abc123")
    with patch.object(prov, "_connect_ssh", side_effect=err):
        res = prov.provision_openwrt_router(host="192.168.1.1", username="root", password="pw", mode="dry_run")

    assert res["status"] == "host_key_verify"
    assert res["host_key"]["fingerprint"] == "SHA256:abc123"
    assert res["host_key"]["status"] == "unknown"


def test_provision_endpoint_auth_and_status_codes(client, auth_header):
    assert client.post(API, json={"host": "192.168.1.1", "password": "pw"}).status_code in (401, 403)

    bad = client.post(API, json={"host": "bad;host", "password": "pw"}, headers=auth_header)
    assert bad.status_code == 400

    with patch("app.routers.integrations.openwrt.provision_openwrt_router", side_effect=PermissionError("bad auth")):
        r = client.post(API, json={"host": "192.168.1.1", "password": "pw"}, headers=auth_header)
        assert r.status_code == 400

    fake = _FakeRouter()
    with patch.object(prov, "_connect_ssh", return_value=fake):
        r = client.post(API, json={"host": "192.168.1.1", "username": "root", "password": "pw", "mode": "dry_run"}, headers=auth_header)
        assert r.status_code == 200
        assert r.json()["status"] == "ok"
