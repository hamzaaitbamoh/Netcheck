import pytest

from netcheck.commands import commands_for, default_commands_text, load_commands, parse_commands
from netcheck.errors import CommandsFileError

from .conftest import REPO


def test_repo_commands_file_matches_packaged_default():
    assert (REPO / "commands.yaml").read_text(encoding="utf-8") == default_commands_text()


def test_builtin_has_switch_and_router_sets():
    table = load_commands(REPO / "commands.yaml")
    switch = commands_for("cisco_ios", "switch", table)
    router = commands_for("cisco_ios", "router", table)
    assert "show vlan brief" in switch and "show vlan brief" not in router
    assert {"show ip ospf neighbor", "show ip bgp summary", "show interfaces description"} <= set(router)
    assert all(c.startswith("show ") for c in switch + router)


def test_unknown_platform_message():
    with pytest.raises(CommandsFileError, match="fortinet"):
        commands_for("fortinet", "switch", {"cisco_ios": {"switch": {"quick": ["show version"]}}})


def test_unknown_role_message():
    with pytest.raises(CommandsFileError, match="role 'firewall'"):
        commands_for("cisco_ios", "firewall", {"cisco_ios": {"switch": {"quick": ["show version"]}}})


def test_full_profile_extends_quick_and_every_role_has_running_config():
    table = load_commands(REPO / "commands.yaml")
    for role in ("switch", "router"):
        quick = commands_for("cisco_ios", role, table, "quick")
        full = commands_for("cisco_ios", role, table, "full")
        assert full[: len(quick)] == quick and len(full) > len(quick) and len(set(full)) == len(full)
        assert "show running-config" in quick


def test_plain_list_role_is_quick_profile():
    table = parse_commands("platforms: {x: {switch: [show version]}}")
    assert table["x"]["switch"] == {"quick": ["show version"], "full": ["show version"]}
    with pytest.raises(CommandsFileError, match="profile"):
        commands_for("x", "switch", table, "huge")


@pytest.mark.parametrize("text", [
    "- a",
    "platforms: {cisco_ios: show version}",
    "platforms: {cisco_ios: [show version]}",
    "platforms: {x: {switch: [1]}}",
    "platforms: {x: {core: [show version]}}",
    "platforms: {x: {switch: {full: [show version]}}}",
    "platforms: {x: {switch: {quick: [show version], deep: [show tech]}}}",
])
def test_invalid_commands_files(text):
    with pytest.raises(CommandsFileError):
        parse_commands(text)
