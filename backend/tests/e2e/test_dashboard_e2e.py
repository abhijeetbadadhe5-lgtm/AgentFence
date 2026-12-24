"""Browser end-to-end checks for the dashboard.

These run only when E2E_BASE_URL points at a running server with the built dashboard, for example:

    set E2E_BASE_URL=http://127.0.0.1:8080
    python -m pytest tests/e2e -v

CI starts the backend, builds the frontend, and sets E2E_BASE_URL before running these tests."""
import os

import pytest

BASE_URL = os.environ.get("E2E_BASE_URL")
pytestmark = pytest.mark.skipif(not BASE_URL, reason="set E2E_BASE_URL to run browser tests")

playwright_sync = pytest.importorskip("playwright.sync_api") if BASE_URL else None


@pytest.fixture(scope="module")
def page():
    with playwright_sync.sync_playwright() as p:
        browser = p.chromium.launch()
        page = browser.new_page()
        yield page
        browser.close()


def sign_in(page, username, password):
    page.goto(BASE_URL)
    page.locator("input[autocomplete='username']").fill(username)
    page.locator("input[autocomplete='current-password']").fill(password)
    page.get_by_role("button", name="Sign in").click()


def test_wrong_password_is_refused(page):
    sign_in(page, "alpha_admin", "wrong-password")
    page.get_by_text("Invalid credentials").wait_for(timeout=10000)


def test_admin_sees_dashboard_after_sign_in(page):
    sign_in(page, "alpha_admin", "Password123!")
    page.locator(".sidebar .nav-item").first.wait_for(timeout=10000)
    assert page.get_by_text("Tamper-Evident Audit Ledger Integrity").is_visible()


def test_policy_page_lists_seeded_policies(page):
    page.get_by_text("Policy Management").click()
    page.get_by_text("Alpha Strict Tenant Isolation").wait_for(timeout=10000)


def test_sign_out_returns_to_sign_in(page):
    page.get_by_role("button", name="Sign out").click()
    page.locator("input[autocomplete='current-password']").wait_for(timeout=10000)
