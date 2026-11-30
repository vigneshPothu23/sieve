import os
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

# Sample names the tests look up in sieve/samples.py. If the samples file is older than the tests (for example, an
# install that copied the tests but not samples.py), stop before collection with one message naming the file.
REQUIRED_SAMPLE_NAMES = (
    "Clean news article",
    "Web page with a hidden instruction",
    "Support e-mail with an exfiltration attempt",
    "Tool output with zero-width obfuscation",
    "Document with smuggled Unicode tag text",
    "Subtle review manipulation",
    "Security article quoting an attack",
    "Recipe with imperative steps",
)


def pytest_sessionstart(session):
    from sieve.samples import SAMPLES
    missing = [name for name in REQUIRED_SAMPLE_NAMES if name not in SAMPLES]
    if missing:
        pytest.exit(
            "sieve/samples.py does not match the tests. Missing sample names: " + "; ".join(missing)
            + ". Replace sieve/samples.py with the copy from the same release as the tests, then run again.",
            returncode=4)


# Accounts used by the approval tests. They live in a temporary database, never in data/.
TEST_PASSWORD = "a-long-test-password-1"
ACCOUNTS = {
    "aegis.reviewer": ("Aegis Reviewer", "firewall"),     # active, may approve agent actions
    "aegis.retired": ("Retired Reviewer", "firewall"),    # deactivated in the fixture
    "prism.analyst": ("Prism Analyst", "inspect"),        # active, but has no Aegis access
    "nexus.admin": ("Nexus Admin", "admin"),              # active, but has no Aegis access
}


@pytest.fixture(scope="session", autouse=True)
def account_database(tmp_path_factory):
    """Point SIEVE_AUTH_DB_PATH at a temporary database with the accounts above, for the whole test session."""
    previous = os.environ.get("SIEVE_AUTH_DB_PATH")
    os.environ["SIEVE_AUTH_DB_PATH"] = str(tmp_path_factory.mktemp("auth") / "auth-test.db")
    from sieve.auth import create_user, init_db, set_user_active

    init_db()
    for username, (display, role) in ACCOUNTS.items():
        create_user(username, display, role, TEST_PASSWORD)
    set_user_active("aegis.retired", False)
    yield
    if previous is None:
        os.environ.pop("SIEVE_AUTH_DB_PATH", None)
    else:
        os.environ["SIEVE_AUTH_DB_PATH"] = previous
