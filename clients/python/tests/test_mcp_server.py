import asyncio
import sys

import pytest

from keepass_access import KeePassAccess, NotRunning, mcp_server
from conftest import ENTRY, PASSWORD, UUID, FakeTransport, entry_response


@pytest.fixture
def server(monkeypatch):
    transport = FakeTransport()
    monkeypatch.setattr(mcp_server, "connect", lambda: KeePassAccess(transport))
    return transport


def test_tools_are_registered():
    tools = {t.name: t for t in asyncio.run(mcp_server.server.list_tools())}
    assert set(tools) == {"keepass_status", "list_entries", "list_fields", "run_with_secrets"}
    for name in ("keepass_status", "list_entries", "list_fields"):
        assert tools[name].annotations.read_only_hint
    assert not tools["run_with_secrets"].annotations.read_only_hint


def test_run_with_secrets_purpose_first_and_required():
    """The approval prompt shows the arguments in order: the purpose goes on top."""
    tool = {t.name: t for t in asyncio.run(mcp_server.server.list_tools())}["run_with_secrets"]
    assert next(iter(tool.input_schema["properties"])) == "purpose"
    assert "purpose" in tool.input_schema["required"]


def test_run_with_secrets_blank_purpose_does_not_run(server, tmp_path):
    marker = tmp_path / "ran"
    text = mcp_server.run_with_secrets("  ", f"New-Item '{marker}'", {"P": "app-db-user"})
    assert text.startswith("Not run: give the purpose") and not marker.exists()


def test_status(server):
    assert "1 unlocked" in mcp_server.keepass_status()


def test_status_locked(monkeypatch):
    monkeypatch.setattr(mcp_server, "connect", lambda: KeePassAccess(FakeTransport({"PING\n": "OK 0\n\n"})))
    assert "locked" in mcp_server.keepass_status()


def test_status_not_running(monkeypatch):
    class Down:
        def exchange(self, request):
            raise NotRunning("not running")

    monkeypatch.setattr(mcp_server, "connect", lambda: KeePassAccess(Down()))
    assert "not running" in mcp_server.keepass_status()


def test_list_entries(server):
    lines = mcp_server.list_entries().split("\n")
    assert lines[0] == "uuid\ttitle\tusername\tnames"
    assert "3f2504e04f8911d39a0c0305e82c3301\tDB\tapp\tapp-db-user, team" in lines
    assert f"{'0' * 32}\tOld\t\t" in lines  # entry gone meanwhile (NOT_FOUND): no user name, no error


def test_list_entries_protected_user_name(monkeypatch):
    t = FakeTransport({f"GET {UUID}\n": entry_response(ENTRY, ["Password", "UserName"])})
    monkeypatch.setattr(mcp_server, "connect", lambda: KeePassAccess(t))
    assert "\tDB\t(protected)\t" in mcp_server.list_entries()


def test_list_entries_old_plugin_shows_no_user_name(monkeypatch):
    t = FakeTransport({f"GET {UUID}\n": entry_response(ENTRY)})
    monkeypatch.setattr(mcp_server, "connect", lambda: KeePassAccess(t))
    assert "3f2504e04f8911d39a0c0305e82c3301\tDB\t\tapp-db-user, team" in mcp_server.list_entries()


def test_list_fields_shows_only_unprotected_values(server):
    lines = mcp_server.list_fields("app-db-user").split("\n")
    assert "Password\tprotected (set)" in lines and "Notes\tprotected (set)" in lines
    assert 'HOST\t"db.example.org"' in lines and 'UserName\t"app"' in lines
    text = "\n".join(lines)
    assert PASSWORD not in text and "second secret line" not in text


def test_list_fields_old_plugin_shows_no_values(server):
    text = mcp_server.list_fields("old-plugin")
    assert "Password\tset" in text and "HOST\tset" in text and "older than 1.4" in text
    assert PASSWORD not in text and "db.example.org" not in text


@pytest.mark.skipif(sys.platform != "win32", reason="Windows shells")
def test_run_with_secrets_masks_only_protected(server):
    text = mcp_server.run_with_secrets("Test.", "Write-Output \"$env:DB_HOST $env:PGPASSWORD\"",
                                       {"PGPASSWORD": "app-db-user", "DB_HOST": "app-db-user#HOST"})
    assert "exit code: 0" in text
    assert "masked in output (protected): PGPASSWORD" in text
    assert "not masked (unprotected): DB_HOST" in text
    assert "db.example.org ***PGPASSWORD***" in text
    assert PASSWORD not in text


@pytest.mark.skipif(sys.platform != "win32", reason="Windows shells")
def test_run_with_secrets_old_plugin_masks_all(server):
    text = mcp_server.run_with_secrets("Test.", "Write-Output \"$env:DB_HOST $env:PGPASSWORD\"",
                                       {"PGPASSWORD": "old-plugin", "DB_HOST": "old-plugin#HOST"})
    assert "masked in output (protected): DB_HOST, PGPASSWORD" in text
    assert "***DB_HOST*** ***PGPASSWORD***" in text
    assert PASSWORD not in text and "db.example.org" not in text


def test_run_with_secrets_locked_does_not_run(server, tmp_path):
    marker = tmp_path / "ran"
    text = mcp_server.run_with_secrets("Test.", f"New-Item '{marker}'", {"P": "locked"})
    assert text.startswith("Not run") and not marker.exists()


def test_run_with_secrets_bare_uuid_refused_without_running(server, tmp_path):
    """Through call_tool, as the client sees it: an error naming the fix, and the command never starts."""
    marker = tmp_path / "ran"
    result = str(asyncio.run(mcp_server.server.call_tool(
        "run_with_secrets", {"purpose": "Test.", "command": f"New-Item '{marker}'", "secrets": {"P": UUID}})))
    assert "Not run: " in result and "put the entry title in front" in result and not marker.exists()


@pytest.mark.parametrize("secrets,expected", [
    ({"P": f"Other | {UUID}"}, "does not match"),
    ({"P": "missing"}, "Not run: "),
    ({"bad name": "app-db-user"}, "invalid environment variable name"),
])
def test_run_with_secrets_reports_reference_errors(server, secrets, expected):
    text = mcp_server.run_with_secrets("Test.", "Write-Output x", secrets)
    assert text.startswith("Not run: ") and expected in text


@pytest.mark.skipif(sys.platform != "win32", reason="Windows shells")
def test_run_with_secrets_titled_uuid(server):
    text = mcp_server.run_with_secrets("Test.", "Write-Output \"$env:DB_HOST\"", {"DB_HOST": f"DB | {UUID}#HOST"})
    assert "exit code: 0" in text and "db.example.org" in text


def test_run_via_mcp_protocol(server):
    """Through the server's call_tool, as a client would."""
    result = asyncio.run(mcp_server.server.call_tool("list_fields", {"ref": "app-db-user"}))
    assert PASSWORD not in str(result)
