import pytest
import os
import sys
import shutil
import tempfile
from pathlib import Path

BACKEND_DIR = Path(__file__).resolve().parent.parent / "IPLoom-Home-Network-Management-System" / "backend"
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

# Isolate storage before importing app.main (which mounts static assets)
_BOOT_TMP = Path(tempfile.mkdtemp(prefix="iploom_suite_"))
os.environ["APP_ENV"] = "test"
os.environ.setdefault("DB_PATH", str(_BOOT_TMP / "boot.duckdb"))
os.environ.setdefault("DB_SCHEMA_PATH", str(BACKEND_DIR / "app" / "schema.sql"))
os.environ.setdefault("ASSETS_DIR", str(_BOOT_TMP / "assets"))
os.environ.pop("SECRET_KEY", None)

from fastapi.testclient import TestClient  # noqa: E402
from app.main import app  # noqa: E402
from app.core.db import init_db, close_shared_connection  # noqa: E402
from app.core.dns_db import close_dns_connection  # noqa: E402
from app.core.config import get_settings  # noqa: E402


@pytest.fixture(scope="function", autouse=True)
def test_db():
    # Setup: Create a temporary directory for the test database
    test_dir = tempfile.mkdtemp()
    db_path = Path(test_dir) / "test_iploom.duckdb"

    # Override settings
    settings = get_settings()
    original_db_path = settings.db_path
    original_schema_path = settings.db_schema_path

    settings.db_path = str(db_path)
    settings.db_schema_path = str(BACKEND_DIR / "app" / "schema.sql")

    # Reset login rate limiter state between tests
    from app.routers import auth as auth_router_mod
    if hasattr(auth_router_mod, "_login_attempts"):
        auth_router_mod._login_attempts.clear()

    # Close any existing connections (safety)
    close_shared_connection()

    # Initialize the test database
    init_db()

    yield db_path

    # Teardown
    close_shared_connection()
    close_dns_connection()
    shutil.rmtree(test_dir, ignore_errors=True)
    settings.db_path = original_db_path
    settings.db_schema_path = original_schema_path


@pytest.fixture
def client():
    # Instantiate without lifespan context manager so background discovery/scheduler loops don't run per test
    return TestClient(app)


@pytest.fixture
def auth_header(client):
    # Helper to get a valid auth header
    username = "testadmin"
    password = "password123"

    # Register
    client.post("/api/v1/auth/register", json={
        "username": username,
        "password": password,
        "full_name": "Test Admin",
        "region": "US"
    })

    # Login
    response = client.post("/api/v1/auth/login", data={
        "username": username,
        "password": password
    })
    token = response.json()["access_token"]
    return {"Authorization": f"Bearer {token}"}
