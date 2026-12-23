import pytest
from argon2 import PasswordHasher
from cryptography.fernet import Fernet
from fastapi.testclient import TestClient

from app import deps
from app.service import AuthService

GOOD = "correct-horse-Battery-9"


class FakeClock:
    def __init__(self, start=1_800_000_000.0):
        self.now = start

    def __call__(self):
        return self.now

    def advance(self, seconds):
        self.now += seconds


@pytest.fixture
def clock():
    return FakeClock()


@pytest.fixture
def service(tmp_path, clock):
    fast = PasswordHasher(time_cost=1, memory_cost=8, parallelism=1)  # speed only; production uses defaults
    svc = AuthService(tmp_path / "auth.db", Fernet.generate_key(), hasher=fast, clock=clock)
    deps.reset_service(svc)
    yield svc
    deps.reset_service(None)


@pytest.fixture
def client(service):
    from app.api import app
    return TestClient(app)
