"""Secrets must never reach disk or any output. These tests are the guarantee."""

from __future__ import annotations

from pathlib import Path

import pytest
from typer.testing import CliRunner

from netcheck import cli
from netcheck.redact import KEY_FILE, Redactor

from .conftest import EXAMPLE_INVENTORY, MOCK_DIR, REPO

R = Redactor(b"\x01" * 32)

# (config line, secret that must disappear, text that must survive)
IOS_CASES = [
    ("enable secret 9 $9$abcDEFghi$JKLmnopQRSTuv", "$9$abcDEFghi$JKLmnopQRSTuv", "enable secret 9 "),
    ("enable secret 5 $1$mERr$hx5rVt7rPNoS4wqbXKX7m0", "$1$mERr$hx5rVt7rPNoS4wqbXKX7m0", "enable secret 5 "),
    ("enable password 7 0822455D0A16", "0822455D0A16", "enable password 7 "),
    ("enable password Plain!Enable", "Plain!Enable", "enable password "),
    ("username admin privilege 15 secret 9 $9$xyZ$123abcDEF", "$9$xyZ$123abcDEF", "username admin privilege 15"),
    ("username netops password 0 Cisco123!", "Cisco123!", "username netops"),
    ("username bob privilege 1 password 7 13061E010803", "13061E010803", "username bob"),
    ("snmp-server community PublicRO RO 10", "PublicRO", " RO 10"),
    ("snmp-server community s3cr3tRW RW", "s3cr3tRW", "snmp-server community"),
    ("snmp-server host 192.0.2.50 version 2c TrapComm", "TrapComm", "192.0.2.50"),
    ("snmp-server host 192.0.2.50 TrapComm2 udp-port 162", "TrapComm2", "udp-port 162"),
    ("snmp-server host 192.0.2.51 informs version 3 priv v3user", "v3user", "version 3 priv"),
    ("snmp-server user v3user G1 v3 auth sha AuthPass1 priv aes 128 PrivPass1", "AuthPass1", "v3user G1"),
    ("snmp-server user v3user G1 v3 auth sha AuthPass1 priv aes 128 PrivPass1", "PrivPass1", "priv aes 128"),
    ("tacacs-server key 7 104D000A0618", "104D000A0618", "tacacs-server key"),
    ("tacacs-server host 192.0.2.60 key TacPlain", "TacPlain", "192.0.2.60"),
    (" key 7 05080F1C2243", "05080F1C2243", " key 7 "),
    (" key 0 RadiusKey!", "RadiusKey!", " key 0 "),
    ("radius-server key 7 RadKey7", "RadKey7", "radius-server"),
    (" server-private 192.0.2.61 key 7 PrivSrvKey", "PrivSrvKey", "192.0.2.61"),
    (" client 192.0.2.70 server-key 7 CoAKey", "CoAKey", "client 192.0.2.70"),
    ("crypto isakmp key IsakmpPSK address 198.51.100.1", "IsakmpPSK", "address 198.51.100.1"),
    ("crypto isakmp key 6 Type6PSK address 198.51.100.2", "Type6PSK", "address 198.51.100.2"),
    ("  pre-shared-key IkePSK", "IkePSK", "pre-shared-key"),
    ("  pre-shared-key local IkeLocal", "IkeLocal", "pre-shared-key local"),
    ("  authentication local pre-share key IkeProfileKey", "IkeProfileKey", "authentication local"),
    ("  key-string 7 KeyChainStr", "KeyChainStr", "key-string 7"),
    (" ip ospf authentication-key 7 OspfKey", "OspfKey", "ip ospf authentication-key"),
    (" ip ospf message-digest-key 1 md5 7 OspfMd5", "OspfMd5", "message-digest-key 1 md5"),
    (" area 0 virtual-link 10.0.0.2 authentication-key VlKey", "VlKey", "virtual-link"),
    (" neighbor 10.0.12.2 password 7 BgpPass", "BgpPass", "neighbor 10.0.12.2"),
    (" neighbor 10.0.12.2 password BgpPlain", "BgpPlain", "neighbor 10.0.12.2"),
    ("ntp authentication-key 1 md5 NtpKey 7", "NtpKey", "ntp authentication-key 1 md5"),
    (" standby 1 authentication md5 key-string HsrpKey", "HsrpKey", "standby 1"),
    (" standby 1 authentication text HsrpText", "HsrpText", "standby 1"),
    (" vrrp 1 authentication text VrrpText", "VrrpText", "vrrp 1"),
    (" password 7 LinePass", "LinePass", " password 7 "),
    (" ppp chap password 0 ChapPass", "ChapPass", "ppp chap"),
    ("ip ftp password FtpPass", "FtpPass", "ip ftp"),
    (" wpa-psk ascii 0 WifiPsk", "WifiPsk", "wpa-psk ascii"),
    # NX-OS
    ("username admin password 5 $5$KEOJ$abcdefghijkl  role network-admin", "$5$KEOJ$abcdefghijkl", "role network-admin"),
    ("snmp-server user admin network-admin auth md5 0xabc123 priv 0xdef456 localizedkey", "0xabc123", "localizedkey"),
    ("snmp-server user admin network-admin auth md5 0xabc123 priv 0xdef456 localizedkey", "0xdef456", "network-admin"),
    ('tacacs-server key 7 "NxTacKey"', '"NxTacKey"', "tacacs-server key 7"),
]

SAFE_LINES = [
    "service password-encryption",
    "no service password-recovery",
    "password encryption aes",
    "security passwords min-length 10",
    "aaa authentication login default group tacacs+ local",
    "ip ospf authentication message-digest",
    " tunnel key 100",
    "The password-recovery mechanism is enabled.",
    "interface GigabitEthernet0/1",
    "snmp-server group NETOPS v3 priv read V1 write V1",
]


@pytest.mark.parametrize("line, secret, kept", IOS_CASES)
def test_ios_secret_removed(line, secret, kept):
    out = R.redact(line, "cisco_ios")
    assert secret not in out
    assert kept in out
    assert "<removed:" in out


@pytest.mark.parametrize("line", SAFE_LINES)
def test_non_secrets_untouched(line):
    assert R.redact(line, "cisco_ios") == line


def test_fingerprint_is_stable_per_key_and_differs_per_secret_and_key():
    a = R.redact("snmp-server community PublicRO RO", "cisco_ios")
    assert a == R.redact("snmp-server community PublicRO RO", "cisco_ios")  # same change -> comparable
    assert a != R.redact("snmp-server community PublicRW RO", "cisco_ios")  # changed secret visible
    assert a != Redactor(b"\x02" * 32).redact("snmp-server community PublicRO RO", "cisco_ios")


def test_redaction_is_idempotent():
    once = R.redact("enable secret 9 $9$abc$def", "cisco_ios")
    assert R.redact(once, "cisco_ios") == once


FORTI = '''config system admin
    edit "admin"
        set accprofile "super_admin"
        set password ENC SH2nlSm9QL9tapcHPXIqAXvX7vBJuuqu22hpa=
    next
end
config vpn ipsec phase1-interface
    edit "TO-HQ"
        set psksecret ENC kjhsdfkjhKJHkjh==
        set keylife 28800
        set passive-mode enable
    next
end
config system snmp community
    edit 1
        set name "FortiCommunity"
    next
end
config user radius
    edit "RAD"
        set secret ENC radiusEncSecret==
    next
end
config user local
    edit "guest"
        set passwd ENC guestEncPass==
    next
end
config vpn certificate local
    edit "srv"
        set password ENC certPassENC==
        set private-key "-----BEGIN ENCRYPTED PRIVATE KEY-----
MIIFHDBOBgkqhkiG9w0BBQ0wQTApBgkqhkiG9w0BBQwwHAQIprivatekeymaterial
-----END ENCRYPTED PRIVATE KEY-----"
        set certificate "-----BEGIN CERTIFICATE-----"
    next
end'''


@pytest.mark.parametrize("secret", [
    "SH2nlSm9QL9tapcHPXIqAXvX7vBJuuqu22hpa=", "kjhsdfkjhKJHkjh==", "FortiCommunity", "radiusEncSecret==",
    "guestEncPass==", "certPassENC==", "privatekeymaterial", "BEGIN ENCRYPTED PRIVATE KEY",
])
def test_fortinet_secrets_removed(secret):
    assert secret not in R.redact(FORTI, "fortinet")


def test_fortinet_structure_kept():
    out = R.redact(FORTI, "fortinet")
    assert "set keylife 28800" in out and "set passive-mode enable" in out
    assert out.count("\n") < FORTI.count("\n")  # private key block collapsed into one token
    assert 'edit "TO-HQ"' in out and "set certificate" in out


# --- end to end: nothing leaks to disk, diff.json or the HTML report ---------------------

MOCK_SECRETS = [
    "FAKEsalt", "FAKEhash", "FAKEuser", "FAKE-ro-c0mmunity", "FAKE0822455D0A16", "FAKE121A0C041104",
    "FAKE-isakmp-PSK-42", "FAKE-ospf-md5-0911", "FAKE-bgp-0822455D",
]


def test_mock_configs_really_contain_the_secrets():
    text = "".join(p.read_text(encoding="utf-8") for p in MOCK_DIR.rglob("show_running_config.txt"))
    for secret in MOCK_SECRETS:
        assert secret in text, f"mock data no longer contains {secret}: the leak test would prove nothing"


def test_no_secret_in_snapshots_diff_json_or_report(tmp_path):
    runner = CliRunner()
    out = tmp_path / "snapshots"
    for phase in ("pre", "post"):
        result = runner.invoke(cli.app, [phase, "-c", "CHG-0042", "-i", str(EXAMPLE_INVENTORY),
                                         "--mock", str(MOCK_DIR), "-o", str(out)])
        assert result.exit_code == 0, result.output
    report = tmp_path / "report.html"
    result = runner.invoke(cli.app, ["report", "-c", "CHG-0042", "-o", str(out), "--out", str(report),
                                     "--intent", str(REPO / "examples" / "intent.yaml")])
    assert result.exit_code == 0, result.output
    diff_result = runner.invoke(cli.app, ["diff", "-c", "CHG-0042", "-o", str(out), "--details"])

    key = (out / "CHG-0042" / KEY_FILE).read_text()
    files = [p for p in out.rglob("*") if p.is_file() and p.name != KEY_FILE] + [report]
    assert any(p.name == "show_running_config.txt" for p in files)
    for path in files:
        text = path.read_text(encoding="utf-8")
        for secret in MOCK_SECRETS:
            assert secret not in text, f"{secret} leaked into {path}"
        assert key not in text, f"redaction key leaked into {path}"
    for secret in MOCK_SECRETS:
        assert secret not in diff_result.output, f"{secret} leaked to the terminal"

    # and the change to the SNMP community is still visible, without its value
    html = report.read_text(encoding="utf-8")
    assert "Global config &#39;snmp-server community&#39; changed" in html
    assert html.count("snmp-server community &lt;removed:") == 2


def test_key_file_reused_between_pre_and_post(tmp_path):
    a = Redactor.for_change(tmp_path)
    b = Redactor.for_change(tmp_path)
    assert a.token("x") == b.token("x")
    assert Path(tmp_path / KEY_FILE).exists()
