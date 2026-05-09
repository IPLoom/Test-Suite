import pytest
import os
import shutil
import tempfile
from pathlib import Path
from fastapi.testclient import TestClient
from app.main import app
from app.core.db import init_db, get_connection, _shared_conn, close_shared_connection
from app.core.dns_db import close_dns_connection
from app.core.config import get_settings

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
    # Ensure schema path is absolute or correct relative to root
    settings.db_schema_path = str(Path(__file__).parent.parent / "IPLoom-Home-Network-Management-System" / "backend" / "app" / "schema.sql")
    
    # Close any existing connections (safety)
    close_shared_connection()
    
    # Initialize the test database
    init_db()
    
    yield db_path
    
    # Teardown
    close_shared_connection()
    close_dns_connection()
    shutil.rmtree(test_dir)
    settings.db_path = original_db_path
    settings.db_schema_path = original_schema_path

@pytest.fixture
def client():
    with TestClient(app) as c:
        yield c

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
