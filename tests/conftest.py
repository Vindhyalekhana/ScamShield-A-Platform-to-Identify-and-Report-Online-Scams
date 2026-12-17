import secrets
import pytest
from fastapi.testclient import TestClient

from backend import database, main
from backend.rate_limiter import rate_limiter
from backend.services import urlhaus_service


@pytest.fixture(autouse=True)
def _clear_urlhaus_cache():
    urlhaus_service.clear_cache()
    yield
    urlhaus_service.clear_cache()


@pytest.fixture()
def isolated_db(tmp_path, monkeypatch):
    """Provide an isolated temporary SQLite database for each test."""
    test_db_path = tmp_path / "test_scamshield.db"
    monkeypatch.setattr(database, "DATABASE_PATH", test_db_path)
    database.initialize_database()
    return test_db_path


@pytest.fixture()
def admin_token(monkeypatch):
    """Configure an ephemeral admin token in memory for test execution."""
    token = secrets.token_urlsafe(32)
    monkeypatch.setattr(main, "ADMIN_TOKEN", token)
    return token


@pytest.fixture()
def client(isolated_db):
    """FastAPI TestClient backed by the isolated temporary database."""
    rate_limiter.reset()
    with TestClient(main.app) as test_client:
        yield test_client
    rate_limiter.reset()
