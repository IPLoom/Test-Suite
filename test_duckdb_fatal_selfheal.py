"""A DuckDB FATAL error poisons the instance; the app must schedule a restart instead of staying down."""
import pytest

from app.core import db as core_db
from app.core.config import get_settings


class _FatalCursor:
    def execute(self, *a, **k):
        raise Exception(
            'FATAL Error: Failed: database has been invalidated because of a previous fatal error. '
            'Original error: "Unaligned fetch in validity and main column data for update"'
        )


class _OkCursor:
    def execute(self, *a, **k):
        return self

    def close(self):
        pass


@pytest.fixture
def restarts(monkeypatch):
    calls = []
    monkeypatch.setattr(core_db, "_schedule_restart", lambda reason: calls.append(reason))
    return calls


def test_fatal_error_schedules_restart_in_production(monkeypatch, restarts):
    monkeypatch.setattr(get_settings(), "app_env", "production", raising=False)
    cur = core_db._ManagedCursor(_FatalCursor(), lambda: None)
    with pytest.raises(Exception, match="invalidated"):
        cur.execute("UPDATE devices SET status = 'x'")
    assert len(restarts) == 1


def test_fatal_error_does_not_restart_in_development(monkeypatch, restarts):
    monkeypatch.setattr(get_settings(), "app_env", "development", raising=False)
    cur = core_db._ManagedCursor(_FatalCursor(), lambda: None)
    with pytest.raises(Exception):
        cur.execute("SELECT 1")
    assert restarts == []


def test_normal_execute_unaffected(monkeypatch, restarts):
    monkeypatch.setattr(get_settings(), "app_env", "production", raising=False)
    ok = _OkCursor()
    cur = core_db._ManagedCursor(ok, lambda: None)
    assert cur.execute("SELECT 1") is ok
    assert restarts == []


def test_write_lock_serializes_write_queries(monkeypatch, restarts):
    import threading

    monkeypatch.setattr(get_settings(), "app_env", "production", raising=False)
    events = []

    class _TrackingLock:
        def __enter__(self):
            events.append("enter")
            return self

        def __exit__(self, *args):
            events.append("exit")
            return False

    cur = core_db._ManagedCursor(_OkCursor(), lambda: None, write_lock=_TrackingLock())
    cur.execute("SELECT * FROM devices")
    assert events == []
    cur.execute("  update devices SET status = 'online'")
    assert events == ["enter", "exit"]
