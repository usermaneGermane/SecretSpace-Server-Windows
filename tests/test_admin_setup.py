"""
The setup's side of the admin web page (DESIGN-ADMIN-WEB.md): the web admins
(`admin password|remove|list`), the page's port and networks, the settings
that carry them to the server, and on Windows the helper's task, its folders
and the firewall rule for the page. As in test_server_setup.py, nothing
touches the real system.
"""

import io
import json
import os
import shlex

import pytest

from test_server_setup import (FakeSystem, run_setup,  # noqa: F401
                               systemctl_present, port_free)
import secretspace_server                                           # noqa: E402
import secretspace_setup                                            # noqa: E402

PASSWORD = "a long admin password"


@pytest.fixture
def owned(monkeypatch):
    """Stands in for the chown to the service user; records each path."""
    paths = []
    monkeypatch.setattr(secretspace_setup, "_own_file",
                        lambda path: paths.append(path) or True)
    return paths


def admin_cmd(tmp_path, *argv, platform="linux", answers=(), system=None):
    store = tmp_path / "store"
    extra = ["--store", str(store)] if platform == "linux" else []
    return run_setup(tmp_path, answers, ["admin", *extra, *argv],
                     platform=platform, system=system)


def users(tmp_path):
    return secretspace_server.AdminUsers(str(tmp_path / "store" / "_v2"))


def set_up(tmp_path, platform="linux"):
    run_setup(tmp_path, argv=["setup", "--host", "0.0.0.0", "--port", "8787"],
              platform=platform)


def settings(tmp_path):
    return secretspace_setup.read_settings(tmp_path / "sync.env")


# --- admin password ---------------------------------------------------------------

def test_admin_password_asks_twice_and_stores_a_scrypt_hash(tmp_path, owned):
    out, system = admin_cmd(tmp_path, "password", "alice",
                            answers=[PASSWORD, PASSWORD])
    assert users(tmp_path).names() == ["alice"]
    assert users(tmp_path).verify("alice", PASSWORD)
    text = (tmp_path / "store" / "_v2" / "admin_web.json").read_text()
    assert PASSWORD not in text and '"n": 32768' in text
    assert "Added the web admin alice" in out
    assert "https://<this server>/admin" in out
    assert not system.calls and not system.restarted


def test_the_file_and_a_new_v2_folder_go_to_the_service_account(tmp_path, owned):
    admin_cmd(tmp_path, "password", "alice", answers=[PASSWORD, PASSWORD])
    v2 = str(tmp_path / "store" / "_v2")
    assert owned == [v2, os.path.join(v2, "admin_web.json")]
    owned.clear()
    admin_cmd(tmp_path, "password", "bob", answers=[PASSWORD, PASSWORD])
    assert owned == [os.path.join(v2, "admin_web.json")]   # _v2 was there


def test_on_windows_the_store_beside_sync_env_and_no_chown(tmp_path, owned):
    admin_cmd(tmp_path, "password", "alice", platform="windows",
              answers=[PASSWORD, PASSWORD])
    assert users(tmp_path).names() == ["alice"] and owned == []


def test_a_password_that_does_not_match_or_is_short_is_asked_again(tmp_path, owned):
    out, _ = admin_cmd(tmp_path, "password", "alice",
                       answers=["short", "short", PASSWORD, "other password!",
                                PASSWORD, PASSWORD])
    assert "at least 12 characters" in out and "not the same" in out
    assert users(tmp_path).verify("alice", PASSWORD)


def test_three_bad_tries_change_nothing(tmp_path, owned):
    with pytest.raises(SystemExit) as stop:
        admin_cmd(tmp_path, "password", "alice", answers=["x", "x"] * 3)
    assert "Nothing changed" in str(stop.value)
    assert users(tmp_path).names() == []


def test_password_from_stdin_for_scripts(tmp_path, owned, monkeypatch):
    monkeypatch.setattr(secretspace_setup.sys, "stdin", io.StringIO(PASSWORD + "\n"))
    admin_cmd(tmp_path, "password", "alice", "--password-stdin")
    assert users(tmp_path).verify("alice", PASSWORD)
    monkeypatch.setattr(secretspace_setup.sys, "stdin", io.StringIO("short\n"))
    with pytest.raises(SystemExit) as stop:
        admin_cmd(tmp_path, "password", "bob", "--password-stdin")
    assert "at least 12" in str(stop.value)
    assert users(tmp_path).names() == ["alice"]


def test_the_password_is_asked_without_echo(tmp_path, owned, monkeypatch):
    asked = []
    monkeypatch.setattr(secretspace_setup.getpass, "getpass",
                        lambda prompt: asked.append(prompt) or PASSWORD)
    secretspace_setup.main(["--config-dir", str(tmp_path), "--platform",
                            "linux", "admin", "--store", str(tmp_path / "store"),
                            "password", "alice"],
                           say=lambda line: None, run=FakeSystem())
    assert asked == ["New password: ", "The same again: "]


@pytest.mark.parametrize("name", ["", ".x", "a b", "a/b", "x" * 33, "ä"])
def test_a_bad_admin_name_is_refused_before_asking(tmp_path, owned, name):
    with pytest.raises(SystemExit) as stop:
        admin_cmd(tmp_path, "password", name)
    assert "admin name" in str(stop.value)


def test_changing_a_password_keeps_one_entry(tmp_path, owned):
    admin_cmd(tmp_path, "password", "alice", answers=[PASSWORD, PASSWORD])
    out, _ = admin_cmd(tmp_path, "password", "alice",
                       answers=["a new password!", "a new password!"])
    assert "Changed the password of alice" in out
    assert users(tmp_path).names() == ["alice"]
    assert users(tmp_path).verify("alice", "a new password!")
    with pytest.raises(SystemExit) as stop:
        admin_cmd(tmp_path, "password", "Alice", answers=[PASSWORD, PASSWORD])
    assert "letter case" in str(stop.value)


def test_web_admins_are_not_accounts(tmp_path, owned):
    """No account is needed, and an account's name gives no web login."""
    admin_cmd(tmp_path, "password", "alice", answers=[PASSWORD, PASSWORD])
    assert not (tmp_path / "store" / "_v2" / "accounts").exists()


# --- admin remove / list ---------------------------------------------------------------

def test_admin_remove_and_list(tmp_path, owned):
    out, _ = admin_cmd(tmp_path, "list")
    assert out == "No web admins: set one with `admin password NAME`."
    for name in ("bob", "alice"):
        admin_cmd(tmp_path, "password", name, answers=[PASSWORD, PASSWORD])
    out, _ = admin_cmd(tmp_path, "list")
    assert out == "Web admins:\n  alice\n  bob"
    out, _ = admin_cmd(tmp_path, "remove", "Bob")
    assert "Bob is not a web admin; nothing changed. bob is" in out
    out, _ = admin_cmd(tmp_path, "remove", "bob")
    assert "bob is no longer a web admin" in out
    out, _ = admin_cmd(tmp_path, "remove", "alice")
    assert "nobody can log in" in out
    assert users(tmp_path).names() == []


def test_list_mentions_the_old_admin_list(tmp_path):
    old = tmp_path / "store" / "_v2" / "admins.json"
    old.parent.mkdir(parents=True)
    old.write_text('{"admins": ["alice"]}')
    out, _ = admin_cmd(tmp_path, "list")
    assert "no longer used" in out


def test_admin_needs_an_action():
    with pytest.raises(SystemExit):
        secretspace_setup.parse_args(["admin"])
    with pytest.raises(SystemExit):
        secretspace_setup.parse_args(["admin", "add", "alice"])   # gone


def test_the_menu_sets_a_password(tmp_path, owned):
    out, _ = run_setup(tmp_path, answers=["5", "password alice", PASSWORD,
                                          PASSWORD, "5", "", "7"],
                       argv=["menu"], platform="windows")
    assert "5) Admin web page (admins, port)" in out
    assert "Added the web admin alice" in out
    assert "Web admins:\n  alice" in out


def test_the_menu_shows_a_refusal_and_carries_on(tmp_path, owned):
    out, _ = run_setup(tmp_path, answers=["5", "port nonsense", "5", "frob x",
                                          "7"],
                       argv=["menu"], platform="windows")
    assert "is not a number" in out
    assert "Nothing changed: type password NAME" in out
    assert "7) Close" in out


# --- admin port / networks ---------------------------------------------------------------

def test_admin_port_writes_the_setting_and_restarts(tmp_path):
    set_up(tmp_path)
    out, system = admin_cmd(tmp_path, "port", "8443",
                            system=FakeSystem(active=True))
    assert settings(tmp_path)["ADMIN_PORT"] == "8443"
    assert settings(tmp_path)["PORT"] == "8787"
    assert system.restarted and "on port 8443" in out


def test_admin_port_zero_turns_the_page_off(tmp_path):
    set_up(tmp_path)
    out, _ = admin_cmd(tmp_path, "port", "0")
    assert settings(tmp_path)["ADMIN_PORT"] == "0"
    assert "The admin page is off." in out
    assert secretspace_setup.admin_port_of(settings(tmp_path)) == 0


@pytest.mark.parametrize("value, why", [("nonsense", "not a number"),
                                        ("70000", "from 1 to 65535"),
                                        ("-1", "from 1 to 65535"),
                                        ("8787", "the sync port")])
def test_a_bad_admin_port(tmp_path, value, why):
    set_up(tmp_path)
    with pytest.raises(SystemExit) as stop:
        admin_cmd(tmp_path, "port", value)
    assert why in str(stop.value)
    assert "ADMIN_PORT" not in settings(tmp_path)


def test_admin_port_before_the_setup(tmp_path):
    with pytest.raises(SystemExit) as stop:
        admin_cmd(tmp_path, "port", "443")
    assert "Run the setup first" in str(stop.value)


# The admin page's ufw rules (5.1.6): added like the sync port's, for each
# of its admin_networks, when ufw is on; only said when it is not.
DEFAULT_SOURCES = ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16",
                   "fc00::/7", "fe80::/10"]


def ufw_allows(system):
    return [c for c in system.ran("ufw allow") if not c.startswith("ufw delete")]


def test_admin_port_with_ufw_on_adds_a_rule_per_admin_network(tmp_path):
    set_up(tmp_path)
    out, system = admin_cmd(tmp_path, "port", "443", system=FakeSystem(ufw=True))
    assert ufw_allows(system) == [
        f"ufw allow from {n} to any port 443 proto tcp" for n in DEFAULT_SOURCES]
    # Loopback needs no rule; nothing is opened to everyone.
    assert not system.ran("from 127.") and not system.ran("from ::1")
    assert not system.ran("0.0.0.0/0") and not system.ran("Anywhere")
    assert "Firewall: allowed 10.0.0.0/8 to port 443." in out
    assert "The admin page is on port 443." in out


def test_admin_networks_with_ufw_on_replace_the_old_rules(tmp_path):
    set_up(tmp_path)
    out, system = admin_cmd(tmp_path, "networks", "10.8.0.0/24, 192.168.1.0/24",
                            system=FakeSystem(ufw=True))
    assert ufw_allows(system) == [
        "ufw allow from 10.8.0.0/24 to any port 443 proto tcp",
        "ufw allow from 192.168.1.0/24 to any port 443 proto tcp"]
    # The rules made for the old networks (the default ones) go.
    assert system.ran("ufw delete allow") == [
        f"ufw delete allow from {n} to any port 443 proto tcp"
        for n in DEFAULT_SOURCES]


def test_the_admin_rules_are_idempotent(tmp_path):
    """The same networks again: no rule is removed, and each is asked for
    once (ufw skips a rule it already has), so none is duplicated."""
    set_up(tmp_path)
    admin_cmd(tmp_path, "networks", "10.8.0.0/24", system=FakeSystem(ufw=True))
    _, system = admin_cmd(tmp_path, "networks", "10.8.0.0/24",
                          system=FakeSystem(ufw=True))
    assert not system.ran("ufw delete")
    assert ufw_allows(system) == [
        "ufw allow from 10.8.0.0/24 to any port 443 proto tcp"]


def test_a_new_admin_port_moves_the_rules(tmp_path):
    set_up(tmp_path)
    admin_cmd(tmp_path, "networks", "10.8.0.0/24")
    _, system = admin_cmd(tmp_path, "port", "8443", system=FakeSystem(ufw=True))
    assert system.ran("ufw delete allow") == [
        "ufw delete allow from 10.8.0.0/24 to any port 443 proto tcp"]
    assert ufw_allows(system) == [
        "ufw allow from 10.8.0.0/24 to any port 8443 proto tcp"]


def test_admin_port_zero_removes_the_rules_and_adds_none(tmp_path):
    set_up(tmp_path)
    admin_cmd(tmp_path, "networks", "10.8.0.0/24")
    _, system = admin_cmd(tmp_path, "port", "0", system=FakeSystem(ufw=True))
    assert system.ran("ufw delete allow") == [
        "ufw delete allow from 10.8.0.0/24 to any port 443 proto tcp"]
    assert not ufw_allows(system)


def test_without_ufw_on_the_admin_rule_is_only_said(tmp_path):
    set_up(tmp_path)
    out, system = admin_cmd(tmp_path, "networks", "10.8.0.0/24")
    assert "ufw is not active, so no firewall rule was added" in out
    assert "sudo ufw allow from 10.8.0.0/24 to any port 443 proto tcp" in out
    assert not system.ran("ufw allow") and not system.ran("ufw delete")


def test_without_ufw_installed_the_admin_rule_is_only_said(tmp_path, monkeypatch):
    set_up(tmp_path)
    monkeypatch.setattr(secretspace_setup.shutil, "which",
                        lambda name: None if name == "ufw" else "/bin/x")
    out, system = admin_cmd(tmp_path, "port", "8443", system=FakeSystem(ufw=True))
    assert "sudo ufw allow from 10.0.0.0/8 to any port 8443 proto tcp" in out
    assert not system.ran("ufw allow") and not system.ran("ufw status")


@pytest.mark.parametrize("everyone", ["0.0.0.0/0", "::/0"])
def test_the_admin_page_is_never_opened_to_everyone(tmp_path, everyone):
    set_up(tmp_path)
    out, system = admin_cmd(tmp_path, "networks", f"10.8.0.0/24,{everyone}",
                            system=FakeSystem(ufw=True))
    assert ufw_allows(system) == [
        "ufw allow from 10.8.0.0/24 to any port 443 proto tcp"]
    assert not system.ran(f"from {everyone}")
    assert f"{everyone} in admin_networks is everyone" in out


def test_on_windows_the_admin_networks_touch_no_ufw(tmp_path):
    set_up(tmp_path, platform="windows")
    _, system = admin_cmd(tmp_path, "networks", "10.8.0.0/24",
                          platform="windows", system=FakeSystem(ufw=True))
    assert not system.ran("ufw")


def test_the_first_setup_opens_the_admin_port_too(tmp_path):
    _, system = run_setup(tmp_path, argv=["setup", "--host", "0.0.0.0",
                                          "--port", "8787"],
                          system=FakeSystem(ufw=True))
    assert "ufw allow from 192.168.1.0/24 to any port 8787 proto tcp" in \
        ufw_allows(system)
    assert "ufw allow from 192.168.0.0/16 to any port 443 proto tcp" in \
        ufw_allows(system)
    # Run again with the same answers: the admin rules are not asked again.
    _, again = run_setup(tmp_path, argv=["setup", "--keep"],
                         system=FakeSystem(ufw=True))
    assert not again.ran("port 443")


def test_a_first_setup_for_this_machine_only_opens_nothing(tmp_path):
    _, system = run_setup(tmp_path, argv=["setup", "--host", "127.0.0.1",
                                          "--port", "8787"],
                          system=FakeSystem(ufw=True))
    assert not system.ran("ufw allow")


def test_admin_networks(tmp_path):
    set_up(tmp_path)
    out, _ = admin_cmd(tmp_path, "networks", "192.168.1.0/24, 10.8.0.0/24")
    assert settings(tmp_path)["ADMIN_NETWORKS"] == "192.168.1.0/24,10.8.0.0/24"
    assert "192.168.1.0/24, 10.8.0.0/24" in out
    admin_cmd(tmp_path, "networks", "default")
    assert "ADMIN_NETWORKS" not in settings(tmp_path)
    with pytest.raises(SystemExit):
        admin_cmd(tmp_path, "networks", "everyone")


def test_the_admin_settings_survive_the_other_commands(tmp_path):
    set_up(tmp_path)
    admin_cmd(tmp_path, "port", "8443")
    admin_cmd(tmp_path, "networks", "10.8.0.0/24")
    run_setup(tmp_path, argv=["setup", "--keep", "--port", "9000",
                              "--allow-from", "192.168.0.1"])
    assert settings(tmp_path)["ADMIN_PORT"] == "8443"
    assert settings(tmp_path)["ADMIN_NETWORKS"] == "10.8.0.0/24"
    assert settings(tmp_path)["PORT"] == "9000"
    env = (tmp_path / "sync.env").read_text()
    assert "SECRETSPACE_ADMIN_PORT=8443\n" in env


def test_the_server_reads_what_the_setup_writes(tmp_path):
    set_up(tmp_path)
    admin_cmd(tmp_path, "port", "8443")
    admin_cmd(tmp_path, "networks", "10.8.0.0/24")
    env = secretspace_setup.read_env(tmp_path / "sync.env")

    class Args:
        admin_port = None
        admin_networks = None
    port, networks = secretspace_server.resolve_admin(Args(), env)
    assert port == 8443 and [str(n) for n in networks] == ["10.8.0.0/24"]
    assert secretspace_server.read_settings_file(str(tmp_path / "sync.env")) == env


def test_running_the_setup_again_leaves_sync_env_byte_identical(tmp_path):
    """What an upgrade runs (`setup --keep`, the Windows installer's step)
    rewrites nothing that is there: the file stays byte for byte the same,
    with HTTPS on and the admin settings set, however often it runs."""
    set_up(tmp_path)
    env = tmp_path / "sync.env"
    env.write_text(secretspace_setup.render_env(
        "0.0.0.0", 8787, ["192.168.0.1"],
        tls=(str(tmp_path / "server.crt"), str(tmp_path / "server.key")),
        admin={"ADMIN_PORT": "8443", "ADMIN_NETWORKS": "10.8.0.0/24"}),
        encoding="utf-8", newline="")
    before = env.read_bytes()
    for platform in ("linux", "linux", "windows"):
        run_setup(tmp_path, argv=["setup", "--keep"], platform=platform)
        assert env.read_bytes() == before, platform


def test_a_helper_change_undone_leaves_sync_env_byte_identical(tmp_path):
    """firewall-allow then firewall-remove, as the deb CI does through the
    helper: the file is the same bytes as before."""
    run_setup(tmp_path, argv=["setup", "--host", "0.0.0.0", "--port", "8787"])
    env = tmp_path / "sync.env"
    env.write_text(secretspace_setup.render_env(
        "0.0.0.0", 8787, tls=("/etc/secretspace/server.crt",
                              "/etc/secretspace/server.key")),
        encoding="utf-8", newline="")
    before = env.read_bytes()
    for action in ("firewall-allow", "firewall-remove"):
        reply, _ = secretspace_setup.helper_dispatch(
            {"action": action, "args": ["10.99.0.0/16"]}, str(tmp_path),
            "linux", FakeSystem())
        assert reply["ok"], reply
    assert env.read_bytes() == before


def test_render_env_writes_only_the_admin_keys():
    text = secretspace_setup.render_env("0.0.0.0", 8787, admin={
        "ADMIN_PORT": "443", "ADMIN_NETWORKS": "", "HOST": "evil"})
    assert text.count("HOST=") == 1
    assert "SECRETSPACE_ADMIN_PORT=443\n" in text
    assert "ADMIN_NETWORKS" not in text


# --- the defer flag the helper uses ------------------------------------------------------

def test_with_defer_restart_the_setup_does_not_restart(tmp_path):
    set_up(tmp_path)
    _, system = run_setup(tmp_path, argv=["--defer-restart", "setup", "--keep",
                                          "--port", "9000"],
                          system=FakeSystem(active=True))
    assert settings(tmp_path)["PORT"] == "9000"
    assert not system.restarted
    _, system = run_setup(tmp_path, argv=["setup", "--keep", "--port", "9001"],
                          system=FakeSystem(active=True))
    assert system.restarted


def test_with_defer_restart_windows_updates_the_task_only(tmp_path):
    set_up(tmp_path, "windows")
    _, system = run_setup(tmp_path, argv=["--defer-restart", "setup", "--keep",
                                          "--port", "9000"], platform="windows")
    assert system.ran("Register-ScheduledTask")
    assert not system.ran("Start-ScheduledTask")
    assert not system.ran("SecretSpace Admin Helper")


# --- Windows: the task, the helper task, the firewall -----------------------------------------

def sync_task(system):
    [task] = [t for t in system.ran("Register-ScheduledTask")
              if "'SecretSpace Sync Server'" in t]
    return task


def test_the_windows_task_carries_the_admin_settings(tmp_path):
    set_up(tmp_path, "windows")
    _, system = admin_cmd(tmp_path, "port", "8443", platform="windows")
    task = sync_task(system)
    assert "--admin-port 8443" in task
    assert "--settings " in task and "sync.env" in task
    assert system.ran("Start-ScheduledTask")


def test_task_arguments():
    args = secretspace_setup.task_arguments(
        r"C:\ProgramData\SecretSpace Server", "0.0.0.0", 9000,
        admin={"ADMIN_PORT": "443", "ADMIN_NETWORKS": "10.0.0.0/8,192.168.0.0/16"})
    words = shlex.split(args, posix=False)
    assert words[words.index("--admin-port") + 1] == "443"
    assert words[words.index("--admin-networks") + 1] == "10.0.0.0/8,192.168.0.0/16"
    # Built as the store, token and log paths are (backslashes on Windows).
    settings = os.path.join(r"C:\ProgramData\SecretSpace Server", "sync.env")
    assert words[words.index("--settings") + 1].strip('"') == settings
    plain = secretspace_setup.task_arguments(r"C:\x", "0.0.0.0", 9000)
    assert "--admin-port" not in plain and "--admin-networks" not in plain


def test_windows_setup_installs_the_helper_task_as_system(tmp_path, security):
    out, system = run_setup(tmp_path, argv=["setup", "--host", "0.0.0.0",
                                            "--port", "8787"],
                            platform="windows")
    [helper] = [t for t in system.ran("Register-ScheduledTask")
                if "'SecretSpace Admin Helper'" in t]
    assert "NT AUTHORITY\\SYSTEM" in helper and "-AtStartup" in helper
    assert "admin-helper" in helper and "[TimeSpan]::Zero" in helper
    assert "--config-dir" in helper
    assert "Start-ScheduledTask -TaskName 'SecretSpace Admin Helper'" in helper
    assert "Admin helper: the task runs" in out
    for folder, service in (("admin-requests", secretspace_setup.MODIFIES),
                            ("admin-replies", secretspace_setup.READS)):
        assert (tmp_path / folder).is_dir()
        assert security.rights(tmp_path / folder) == (service, "own")


def test_the_helper_task_runs_the_setup_program_never_the_server():
    setup = os.path.join("C:\\Program Files", "SecretSpace Server",
                         "SecretSpace-Server-Setup.exe")
    program, prefix = secretspace_setup.helper_command(frozen=True,
                                                       executable=setup)
    assert program == setup and prefix == []
    server = os.path.join("C:\\Program Files", "SecretSpace Server",
                          "SecretSpace-Server.exe")
    program, _ = secretspace_setup.helper_command(frozen=True, executable=server)
    assert program == setup
    program, prefix = secretspace_setup.helper_command(frozen=False,
                                                       executable="python.exe")
    assert program == "python.exe" and prefix[0].endswith("secretspace_setup.py")


def test_windows_firewall_opens_the_admin_port_for_the_local_subnet_only(tmp_path):
    _, system = run_setup(tmp_path, argv=["setup", "--host", "0.0.0.0",
                                          "--port", "8787", "--allow-from",
                                          "192.168.0.1"], platform="windows")
    [rule] = system.ran("New-NetFirewallRule")
    sync, admin = rule.split("SecretSpace Admin Page")
    assert "-LocalPort 8787" in sync and "'192.168.0.1'" in sync
    assert "(TCP 443)" in admin and "-LocalPort 443" in admin
    assert "-RemoteAddress 'LocalSubnet' " in admin and "192.168.0.1" not in admin


def test_windows_admin_port_zero_has_no_admin_rule(tmp_path):
    set_up(tmp_path, "windows")
    _, system = admin_cmd(tmp_path, "port", "0", platform="windows")
    [rule] = system.ran("New-NetFirewallRule")
    assert "Admin Page" not in rule
    assert "--admin-port 0" in sync_task(system)


def test_windows_remove_takes_the_helper_task_too(tmp_path):
    out, system = run_setup(tmp_path, argv=["remove"], platform="windows")
    [script] = system.ran("Unregister-ScheduledTask")
    assert "'SecretSpace Sync Server'" in script
    assert "'SecretSpace Admin Helper'" in script
    assert "Removed the tasks" in out


# --- tls --add-name -------------------------------------------------------------------------

def test_tls_add_name_is_checked_like_the_helper_does(tmp_path):
    set_up(tmp_path)
    with pytest.raises(SystemExit) as stop:
        run_setup(tmp_path, argv=["tls", "--yes", "--add-name", "a,DNS:evil"])
    assert "not an IP address or a host name" in str(stop.value)


def test_tls_add_name_goes_into_the_certificate(tmp_path, monkeypatch):
    set_up(tmp_path)
    made = []

    def make(run, cert, key, ips, names):
        made.append((ips, names))
        return "stop here"
    monkeypatch.setattr(secretspace_setup, "make_certificate", make)
    with pytest.raises(SystemExit):
        run_setup(tmp_path, argv=["tls", "--yes", "--add-name", "10.9.9.9"])
    with pytest.raises(SystemExit):
        run_setup(tmp_path, argv=["tls", "--yes", "--add-name", "Sync.LAN"])
    assert "10.9.9.9" in made[0][0]
    assert "sync.lan" in made[1][1]


# --- the units (Linux) ---------------------------------------------------------------------------

def test_the_unit_lets_the_service_bind_443_and_reach_the_helper():
    unit = secretspace_setup.unit_text()
    assert "AmbientCapabilities=CAP_NET_BIND_SERVICE\n" in unit
    assert "AF_UNIX" in unit and "--settings /etc/secretspace/sync.env" in unit
    here = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    shipped = os.path.join(here, "server", "secretspace-sync.service")
    if os.path.exists(shipped):          # the Linux repository ships it
        with open(shipped, encoding="utf-8") as f:
            assert f.read().replace("\r\n", "\n") == unit


def test_admin_helper_is_a_command():
    args = secretspace_setup.parse_args(["--platform", "linux", "admin-helper",
                                         "--socket", "/tmp/x.sock"])
    assert args.command == "admin-helper" and args.socket == "/tmp/x.sock"
    assert secretspace_setup.COMMANDS["admin-helper"] is \
        secretspace_setup.cmd_admin_helper


def test_admin_helper_needs_root(monkeypatch):
    monkeypatch.setattr(secretspace_setup, "is_admin", lambda platform: False)
    with pytest.raises(SystemExit) as stop:
        secretspace_setup.main(["--platform", "linux", "admin-helper"])
    assert "sudo" in str(stop.value)


def test_the_helper_and_the_server_agree_on_the_socket():
    assert json.dumps(secretspace_server.HELPER_SOCKET).startswith('"/run/')
