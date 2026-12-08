import pytest

from netcheck.credentials import Credentials, resolve_credentials
from netcheck.errors import CredentialsError


def fail_prompt(prompt: str) -> str:
    raise AssertionError(f"should not prompt: {prompt}")


def test_env_vars_take_precedence_and_secret_defaults_to_password():
    env = {"NETCHECK_USERNAME": "netops", "NETCHECK_PASSWORD": "pw"}
    creds = resolve_credentials(allow_empty=False, env=env, ask=fail_prompt, ask_secret=lambda p: "")
    assert creds == Credentials("netops", "pw", "pw")


def test_explicit_secret():
    env = {"NETCHECK_USERNAME": "netops", "NETCHECK_PASSWORD": "pw", "NETCHECK_SECRET": "en"}
    assert resolve_credentials(False, env=env, ask=fail_prompt, ask_secret=fail_prompt).secret == "en"


def test_prompts_when_env_missing():
    answers = iter(["pw", "en"])
    creds = resolve_credentials(False, env={}, ask=lambda p: "admin", ask_secret=lambda p: next(answers))
    assert creds == Credentials("admin", "pw", "en")


def test_ssh_requires_username():
    with pytest.raises(CredentialsError, match="username is required"):
        resolve_credentials(False, env={}, ask=lambda p: "", ask_secret=lambda p: "")


def test_console_allows_empty_credentials():
    seen = []
    creds = resolve_credentials(True, env={}, ask=lambda p: seen.append(p) or "", ask_secret=lambda p: "")
    assert creds.is_empty
    assert "leave empty" in seen[0]


def test_empty_env_vars_count_as_set_for_console():
    env = {"NETCHECK_USERNAME": "", "NETCHECK_PASSWORD": "", "NETCHECK_SECRET": ""}
    assert resolve_credentials(True, env=env, ask=fail_prompt, ask_secret=fail_prompt).is_empty


def test_non_interactive_without_env_fails():
    with pytest.raises(CredentialsError, match="NETCHECK_USERNAME"):
        resolve_credentials(False, env={}, interactive=False)


def test_password_not_in_repr():
    assert "s3cret" not in repr(Credentials("u", "s3cret", "s3cret"))
