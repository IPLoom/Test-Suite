import io
import stat
import threading
from types import SimpleNamespace

from app.routers.ssh import _ACTIVE_SESSIONS, _sessions_lock

API = "/api/v1/ssh/sftp"


class FakeSFTP:
    def __init__(self):
        self.dirs = {"/home/pi", "/home/pi/docs"}
        self.files = {"/home/pi/hello.txt": b"hello world"}

    def normalize(self, path):
        if path in (".", ""):
            return "/home/pi"
        return path.rstrip("/") or "/"

    def listdir_attr(self, path):
        if path not in self.dirs:
            raise FileNotFoundError(path)
        out = []
        for d in sorted(self.dirs):
            if d != path and d.rsplit("/", 1)[0] == path:
                out.append(SimpleNamespace(filename=d.rsplit("/", 1)[1], st_mode=stat.S_IFDIR | 0o755, st_size=4096, st_mtime=1700000000))
        for f, data in sorted(self.files.items()):
            if f.rsplit("/", 1)[0] == path:
                out.append(SimpleNamespace(filename=f.rsplit("/", 1)[1], st_mode=stat.S_IFREG | 0o644, st_size=len(data), st_mtime=1700000001))
        return out

    def stat(self, path):
        if path in self.dirs:
            return SimpleNamespace(st_mode=stat.S_IFDIR | 0o755, st_size=4096)
        if path in self.files:
            return SimpleNamespace(st_mode=stat.S_IFREG | 0o644, st_size=len(self.files[path]))
        raise FileNotFoundError(path)

    lstat = stat

    def open(self, path, mode="rb"):
        if "r" in mode:
            if path not in self.files:
                raise FileNotFoundError(path)
            return io.BytesIO(self.files[path])
        buf = io.BytesIO()
        orig_close = buf.close

        def _save_close():
            self.files[path] = buf.getvalue()
            orig_close()

        buf.close = _save_close
        return buf

    def mkdir(self, path):
        self.dirs.add(path)

    def rename(self, old_p, new_p):
        if old_p in self.files:
            self.files[new_p] = self.files.pop(old_p)
        elif old_p in self.dirs:
            self.dirs.remove(old_p)
            self.dirs.add(new_p)
        else:
            raise FileNotFoundError(old_p)

    def remove(self, path):
        if path not in self.files:
            raise FileNotFoundError(path)
        del self.files[path]

    def rmdir(self, path):
        if path not in self.dirs:
            raise FileNotFoundError(path)
        self.dirs.remove(path)

    def chmod(self, path, mode):
        if path not in self.files and path not in self.dirs:
            raise FileNotFoundError(path)
        self.last_chmod = (path, mode)


class FakeSession:
    def __init__(self):
        self.sftp = FakeSFTP()
        self.sftp_lock = threading.Lock()

    def get_sftp(self):
        return self.sftp


def _register(sid: str, owner: str):
    sess = FakeSession()
    with _sessions_lock:
        _ACTIVE_SESSIONS[sid] = (owner, sess)
    return sess


def test_sftp_requires_auth_and_session_ownership(client, auth_header):
    _register("sid-other", "someone_else")
    try:
        assert client.get(f"{API}/sid-other/list").status_code in (401, 403)
        assert client.get(f"{API}/sid-other/list", headers=auth_header).status_code == 404
    finally:
        with _sessions_lock:
            _ACTIVE_SESSIONS.pop("sid-other", None)


def test_sftp_list_upload_download_mkdir_rename_delete(client, auth_header):
    me = client.get("/api/v1/auth/me", headers=auth_header).json()["username"]
    _register("sid-1", me)
    try:
        r = client.get(f"{API}/sid-1/list", headers=auth_header)
        assert r.status_code == 200
        body = r.json()
        assert body["cwd"] == "/home/pi"
        assert [e["name"] for e in body["entries"]] == ["docs", "hello.txt"]

        dl = client.get(f"{API}/sid-1/download", params={"path": "/home/pi/hello.txt"}, headers=auth_header)
        assert dl.status_code == 200 and dl.content == b"hello world"

        up = client.post(
            f"{API}/sid-1/upload",
            params={"path": "/home/pi"},
            files={"file": ("note.txt", b"new content", "text/plain")},
            headers=auth_header,
        )
        assert up.status_code == 200 and up.json()["size"] == 11

        assert client.post(f"{API}/sid-1/mkdir", json={"path": "/home/pi/tmp"}, headers=auth_header).status_code == 200
        assert client.post(f"{API}/sid-1/chmod", json={"path": "/home/pi/note.txt", "mode": "0755"}, headers=auth_header).status_code == 200
        assert client.post(f"{API}/sid-1/chmod", json={"path": "/home/pi/note.txt", "mode": "999"}, headers=auth_header).status_code == 422
        assert client.post(f"{API}/sid-1/rename", json={"old_path": "/home/pi/note.txt", "new_path": "/home/pi/note2.txt"}, headers=auth_header).status_code == 200
        assert client.delete(f"{API}/sid-1", params={"path": "/home/pi/note2.txt"}, headers=auth_header).status_code == 200
        assert client.delete(f"{API}/sid-1", params={"path": "/home/pi/tmp"}, headers=auth_header).status_code == 200
    finally:
        with _sessions_lock:
            _ACTIVE_SESSIONS.pop("sid-1", None)
