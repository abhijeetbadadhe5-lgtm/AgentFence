"""Login throttling: unit behaviour of LoginThrottle and its effect on the login endpoint."""
import pytest
from starlette.testclient import TestClient

from app.main import app
from app.api import routes
from app.core.ratelimit import LoginThrottle
from app.database.seed import seed_database, DEV_USER_PASSWORD


class FakeClock:
    def __init__(self):
        self.now = 1000.0

    def __call__(self):
        return self.now


def test_throttle_blocks_after_limit_and_recovers_after_window():
    clock = FakeClock()
    throttle = LoginThrottle(max_failures=3, window_seconds=60, clock=clock)
    for _ in range(3):
        assert throttle.retry_after("k") is None
        throttle.record_failure("k")
    assert throttle.retry_after("k") is not None
    clock.now += 61
    assert throttle.retry_after("k") is None


def test_throttle_keys_are_independent_and_reset_clears_key():
    clock = FakeClock()
    throttle = LoginThrottle(max_failures=2, window_seconds=60, clock=clock)
    throttle.record_failure("a")
    throttle.record_failure("a")
    assert throttle.retry_after("a") is not None
    assert throttle.retry_after("b") is None
    throttle.reset("a")
    assert throttle.retry_after("a") is None


def test_retry_after_reports_remaining_window():
    clock = FakeClock()
    throttle = LoginThrottle(max_failures=1, window_seconds=100, clock=clock)
    throttle.record_failure("k")
    clock.now += 40
    assert 55 <= throttle.retry_after("k") <= 61


@pytest.fixture
def client():
    seed_database(force=True)
    routes.login_throttle._failures.clear()
    with TestClient(app) as c:
        yield c
    routes.login_throttle._failures.clear()


def test_endpoint_returns_429_after_repeated_failures(client):
    for _ in range(routes.login_throttle.max_failures):
        r = client.post("/api/v1/auth/login", json={"username": "beta_admin", "password": "wrong"})
        assert r.status_code == 401
    blocked = client.post("/api/v1/auth/login", json={"username": "beta_admin", "password": DEV_USER_PASSWORD})
    assert blocked.status_code == 429
    assert int(blocked.headers["Retry-After"]) >= 1


def test_successful_login_clears_failures(client):
    for _ in range(routes.login_throttle.max_failures - 1):
        client.post("/api/v1/auth/login", json={"username": "beta_researcher", "password": "wrong"})
    ok = client.post("/api/v1/auth/login", json={"username": "beta_researcher", "password": DEV_USER_PASSWORD})
    assert ok.status_code == 200
    for _ in range(routes.login_throttle.max_failures - 1):
        client.post("/api/v1/auth/login", json={"username": "beta_researcher", "password": "wrong"})
    again = client.post("/api/v1/auth/login", json={"username": "beta_researcher", "password": "wrong"})
    assert again.status_code == 401  # counter restarted, not yet blocked


def test_agent_login_is_throttled_separately_from_users(client):
    for _ in range(routes.login_throttle.max_failures):
        client.post("/api/v1/auth/login", json={"agent_id": "agent_beta_analytics", "agent_secret": "bad"})
    assert client.post("/api/v1/auth/login", json={"agent_id": "agent_beta_analytics", "agent_secret": "bad"}).status_code == 429
    ok_user = client.post("/api/v1/auth/login", json={"username": "beta_admin", "password": DEV_USER_PASSWORD})
    assert ok_user.status_code == 200
