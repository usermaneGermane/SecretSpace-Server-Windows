"""
Windows: the server's folder in %ProgramData% belongs to the administrators,
whoever was there first (5.4.0, SEC-71). The first part runs anywhere on the
stand-in of conftest.py; the second, on Windows only, sets and reads real
rights in a scratch folder with the rights of %ProgramData%.
"""

import os
import re
import subprocess
import types

import pytest

from test_server_setup import (FakeSystem, run_setup,  # noqa: F401
                               systemctl_present, port_free)
import secretspace_server                                           # noqa: E402
import secretspace_setup                                            # noqa: E402

SOMEONE = "S-1-5-21-9-9-9-1007"
READS, MODIFIES = secretspace_setup.READS, secretspace_setup.MODIFIES
FIRST = ("setup", "--host", "0.0.0.0", "--port", "9000")
UPGRADE = ("setup", "--keep", "--installed")


def setup(folder, *argv, **kw):
    return run_setup(folder, argv=argv, platform="windows", **kw)


@pytest.fixture
def home(tmp_path):
    """Where %ProgramData%\\SecretSpace Server would be."""
    return tmp_path / "SecretSpace Server"


@pytest.fixture
def installed(home):
    """A server as 5.1.x left it, with a login and a vault."""
    setup(home, *FIRST)
    v2 = home / "store" / "_v2"
    for path, text in (("sessions/real.json", "{}"), ("accounts/a.json", "{}"),
                       ("vaults/x/vault.enc", "blob"),
                       ("admin_web.json", "{}")):
        (v2 / path).parent.mkdir(parents=True, exist_ok=True)
        (v2 / path).write_text(text)
    return home


def owned_by(security, sid, *paths):
    for path in paths:
        security.owners[os.path.normpath(str(path))] = sid


def aside(home):
    return [p for p in home.parent.iterdir() if ".untrusted-" in p.name]


# --- what the setup decides -------------------------------------------------------

def test_a_first_install_gives_the_folder_its_rights_before_anything_is_in_it(
        home, security):
    setup(home, *FIRST)
    assert security.applied[0] == (str(home), READS, "own")
    for name in ("store", "logs", "backups", "admin-requests"):
        assert security.rights(home / name) == (MODIFIES, "own")
    assert security.rights(home / "admin-replies") == (READS, "own")


def test_an_upgrade_goes_through_everything(installed, security):
    security.applied.clear()
    (installed / "admin-update").mkdir()
    (installed / "admin-update" / "old.exe").write_text("MZ")
    out, _ = setup(installed, *UPGRADE)
    v2 = installed / "store" / "_v2"
    assert security.rights(installed) == (READS, "own")
    assert security.rights(installed / "sync.env") == (READS, "file")
    assert security.rights(v2) == (MODIFIES, "dir")
    assert security.rights(v2 / "vaults" / "x" / "vault.enc") == (MODIFIES, "file")
    assert not (installed / "admin-update").exists()
    # Parents first: what is inside cannot be swapped any more.
    order = [path for path, _, _ in security.applied]
    assert order.index(str(installed)) < order.index(str(v2)) < \
        order.index(str(v2 / "sessions")) < \
        order.index(str(v2 / "sessions" / "real.json"))
    assert (v2 / "sessions" / "real.json").exists()
    assert (v2 / "admin_web.json").exists() and "another user" not in out


def test_what_another_user_put_in_is_not_believed(installed, security):
    v2 = installed / "store" / "_v2"
    (v2 / "sessions" / "forged.json").write_text('{"username": "alice"}')
    (v2 / "signup.json").write_text('{"open": true, "code": "known"}')
    (installed / "admin-requests" / ("a" * 32 + ".json")).write_text("{}")
    (v2 / "vaults" / "x" / "restored.enc").write_text("by hand?")
    token = (installed / "token").read_text()
    owned_by(security, SOMEONE, v2 / "sessions" / "forged.json",
             v2 / "signup.json", v2 / "admin_web.json", installed / "token",
             installed / "admin-requests" / ("a" * 32 + ".json"),
             v2 / "vaults" / "x" / "restored.enc")
    out, _ = setup(installed, *UPGRADE)
    assert sorted(os.listdir(v2 / "sessions")) == ["real.json"]
    assert not (v2 / "signup.json").exists()
    assert not (v2 / "admin_web.json").exists()
    assert any(n.startswith("admin_web.json.untrusted-") for n in os.listdir(v2))
    assert os.listdir(installed / "admin-requests") == []
    assert (installed / "token").read_text() != token          # a new one
    assert (v2 / "vaults" / "x" / "restored.enc").exists()     # kept, and said
    assert "restored.enc was made by another user" in out
    # The upgrade runs in a hidden window.
    assert "forged.json" in (installed / "logs" / "setup.log").read_text()


def test_the_servers_own_files_stay(installed, security):
    v2 = installed / "store" / "_v2"
    owned_by(security, "S-1-5-19", v2 / "sessions" / "real.json",
             v2 / "admin_web.json", v2 / "accounts")
    out, _ = setup(installed, *UPGRADE)
    assert (v2 / "sessions" / "real.json").exists()
    assert (v2 / "admin_web.json").exists() and "another user" not in out


def test_what_an_administrator_copied_in_stays(installed, security):
    """Apps know the server by its certificate: a new one would stop all."""
    (installed / "server.key").write_text("theirs")
    owned_by(security, "S-1-5-21-1-1-1-1001", installed / "server.key")
    setup(installed, *UPGRADE)
    assert (installed / "server.key").read_text() == "theirs"


@pytest.mark.parametrize("argv, port", [(FIRST, "9000"),
                                        (("setup", "--keep"), "8787")])
def test_a_folder_someone_made_before_the_first_install_is_not_used(
        home, security, argv, port):
    """``--keep``: the installer takes a sync.env that is there for an
    earlier install, and then nobody is there to answer questions."""
    (home / "store" / "_v2").mkdir(parents=True)
    (home / "sync.env").write_text("SECRETSPACE_HOST=0.0.0.0\n"
                                   "SECRETSPACE_PORT=6666\n"
                                   "SECRETSPACE_ADMIN_NETWORKS=0.0.0.0/0\n")
    (home / "token").write_text("known-to-someone-else")
    (home / "store" / "_v2" / "admin_web.json").write_text('{"admins": {}}')
    owned_by(security, SOMEONE, home)
    out, _ = setup(home, *argv)
    env = secretspace_setup.read_env(home / "sync.env")
    assert env == {"SECRETSPACE_HOST": "0.0.0.0", "SECRETSPACE_PORT": port}
    assert "known" not in (home / "token").read_text()
    assert not (home / "store" / "_v2").exists()
    [kept] = aside(home)
    assert (kept / "token").read_text() == "known-to-someone-else"
    assert "made by another user" in out


def test_an_installed_servers_folder_is_taken_back_with_its_vaults(
        installed, security):
    owned_by(security, SOMEONE, installed)
    out, _ = setup(installed, *UPGRADE)
    assert aside(installed) == []
    assert (installed / "store" / "_v2" / "vaults" / "x" / "vault.enc").exists()
    assert security.rights(installed) == (READS, "own")
    assert "replace the token" in out


def test_a_folder_that_cannot_be_protected_stops_the_setup(home, security,
                                                           monkeypatch):
    def refuse(path, service, kind="own"):
        raise OSError("denied")
    monkeypatch.setattr(security, "apply", refuse)
    system = FakeSystem()
    with pytest.raises(SystemExit) as stop:
        setup(home, *FIRST, system=system)
    assert "Could not protect" in str(stop.value)
    assert not system.ran("Register-ScheduledTask")


def test_the_helper_changing_a_setting_does_not_go_through_the_store(
        installed, security):
    security.applied.clear()
    setup(installed, "--defer-restart", "setup", "--keep", "--port", "9100")
    assert not [p for p, _, _ in security.applied if "_v2" in p]


def test_an_old_name_folder_someone_else_made_is_not_taken_over(
        tmp_path, security, monkeypatch):
    monkeypatch.setenv("ProgramData", str(tmp_path))
    monkeypatch.setattr(secretspace_setup, "is_admin", lambda platform: True)
    old = tmp_path / "PassMan Server"
    old.mkdir()
    (old / "sync.env").write_text("PASSMAN_HOST=0.0.0.0\nPASSMAN_PORT=6666\n")
    owned_by(security, SOMEONE, old)
    said = []
    secretspace_setup.main(["--platform", "windows", "setup", "--keep"],
                           ask=None, say=said.append, run=FakeSystem())
    new = tmp_path / "SecretSpace Server"
    assert secretspace_setup.read_env(new / "sync.env") == {
        "SECRETSPACE_HOST": "0.0.0.0", "SECRETSPACE_PORT": "8787"}
    assert (old / "sync.env").exists() and "not used" in said[0]


# --- certificate and update: nothing prepared is used ------------------------------

def test_the_key_never_goes_into_a_file_that_was_there(installed, monkeypatch):
    for name in ("server.key.new", "server.crt.new"):
        (installed / name).write_text("mine")
    seen = []

    def make(run, cert, key, ips, names):
        assert os.path.dirname(cert) == os.path.dirname(key)
        assert os.listdir(os.path.dirname(key)) == []
        seen.append(os.path.basename(os.path.dirname(key)))
        for path in (cert, key):
            with open(path, "w") as f:
                f.write("new")
    monkeypatch.setattr(secretspace_setup, "make_certificate", make)
    monkeypatch.setattr(secretspace_setup, "certificate_fingerprint",
                        lambda path: "aa")
    for _ in range(2):
        setup(installed, "tls", "on", "--yes")
    assert len(set(seen)) == 2
    assert all(re.fullmatch(r"\.tls-[0-9a-f]{32}", name) for name in seen)
    assert (installed / "server.key").read_text() == "new"
    assert (installed / "server.key.new").read_text() == "mine"
    assert not [n for n in os.listdir(installed) if n.startswith(".tls-")]


def test_every_update_gets_a_folder_of_its_own(tmp_path, security):
    (tmp_path / "admin-update").mkdir()
    (tmp_path / "admin-update" / "version.dll").write_text("planted")
    first = secretspace_setup.update_folder(str(tmp_path))
    second = secretspace_setup.update_folder(str(tmp_path))
    assert first != second and os.listdir(second) == []
    assert security.rights(second) == (None, "own")
    assert os.listdir(tmp_path) == [os.path.basename(second)]


def test_an_update_folder_that_cannot_be_protected_installs_nothing(
        tmp_path, security, monkeypatch):
    from test_admin_helper import release

    def refuse(path, service, kind="own"):
        raise OSError("denied")
    monkeypatch.setattr(security, "apply", refuse)
    launched = []
    done, message = secretspace_setup.update_windows(
        FakeSystem(), str(tmp_path), fetch=release(), launch=launched.append,
        current="5.1.0")
    assert not done and launched == [] and "Nothing was installed" in message


# --- Linux: the same trick with links ------------------------------------------------

linux = pytest.mark.skipif(os.name == "nt", reason="links and owners of Linux")


@pytest.fixture
def service(monkeypatch):
    """The service user is this one: what is changed can be told by fchown."""
    import pwd
    given = []
    real = os.fchown
    monkeypatch.setattr(pwd, "getpwnam", lambda name: types.SimpleNamespace(
        pw_uid=os.getuid(), pw_gid=os.getgid()))
    monkeypatch.setattr(os, "fchown", lambda fd, u, g: given.append(
        os.readlink(f"/proc/self/fd/{fd}")) or real(fd, u, g))
    return given


@linux
def test_a_file_and_a_folder_are_handed_over(tmp_path, service):
    (tmp_path / "f").write_text("x")
    for path in (tmp_path / "f", tmp_path):
        assert secretspace_setup._own_file(str(path))
    assert service == [str(tmp_path / "f"), str(tmp_path)]


@linux
@pytest.mark.parametrize("kind", ["link", "folder link", "hard link", "pipe"])
def test_the_owner_is_never_changed_through_a_link(tmp_path, service, kind):
    target = tmp_path / "shadow"
    target.mkdir() if kind == "folder link" else target.write_text("root's")
    path = tmp_path / "admin_web.json"
    if kind == "hard link":
        os.link(target, path)
    elif kind == "pipe":
        os.mkfifo(path)
    else:
        os.symlink(target, path)
    with pytest.raises(SystemExit) as stop:
        secretspace_setup._own_file(str(path))
    assert "owner was not changed" in " ".join(str(stop.value).split())
    assert service == []


@linux
@pytest.mark.skipif(os.name != "nt" and os.getuid() == 0, reason="is root")
def test_an_admin_password_is_not_written_through_a_link(tmp_path, service):
    store, elsewhere = tmp_path / "store", tmp_path / "etc"
    store.mkdir()
    elsewhere.mkdir()
    os.symlink(elsewhere, store / "_v2")
    with pytest.raises(SystemExit) as stop:
        run_setup(tmp_path, ["a long admin password"] * 2,
                  ["admin", "--store", str(store), "password", "root1"])
    assert "a link that root did not make" in str(stop.value)
    assert os.listdir(elsewhere) == [] and service == []


# --- Windows: real rights -------------------------------------------------------------

windows = pytest.mark.skipif(os.name != "nt", reason="rights of Windows")

#: icacls /grant arguments that make a folder's rights those of %ProgramData%.
PROGRAM_DATA = ("*S-1-5-18:(OI)(CI)F", "*S-1-5-32-544:(OI)(CI)F",
                "*S-1-3-0:(OI)(CI)(IO)F", "*S-1-5-32-545:(OI)(CI)RX",
                "*S-1-5-32-545:(CI)(WD,AD,WEA,WA)")


def icacls(*args):
    done = subprocess.run(["icacls", *map(str, args)], capture_output=True,
                          text=True)
    assert done.returncode == 0, done.stdout + done.stderr
    return done.stdout


def rights(path):
    """{SID: rights} as icacls names them, and whether any is inherited from
    above; read from the SDDL that Get-Acl gives, the same in any language."""
    # Started from PowerShell 7 (as on GitHub) its module folders would be
    # handed on, and Windows PowerShell cannot load Get-Acl from those.
    env = {k: v for k, v in os.environ.items() if k.upper() != "PSMODULEPATH"}
    done = subprocess.run(
        ["powershell", "-NoProfile", "-Command",
         f"(Get-Acl -LiteralPath '{path}').Sddl"], capture_output=True,
        text=True, env=env)
    sddl = done.stdout.strip()
    assert sddl, done.stderr        # nothing read is not "no rights"
    aces = re.findall(r"\(([^)]*)\)", sddl)
    return sddl, {ace.split(";")[5]: ace.split(";")[2] for ace in aces}


@pytest.fixture
def real(monkeypatch):
    """The real thing. Giving files to the Administrators group takes an
    administrator; run by someone else, the owner stays who it is, and an
    extra rule lets the test itself go on looking."""
    import ctypes
    made = secretspace_setup.WindowsSecurity()
    if not ctypes.windll.shell32.IsUserAnAdmin():
        made.owner_sid = made.me()
        made.extra = ((made.me(), "FA"),)
    monkeypatch.setattr(secretspace_setup, "windows_security", made)
    return made


@pytest.fixture
def program_data(tmp_path, real):
    base, extra = tmp_path / "PD", real.extra
    base.mkdir()
    icacls(base, "/inheritance:r", "/grant:r", *PROGRAM_DATA,
           f"*{real.me()}:(OI)(CI)F")
    yield base
    # Whatever the test left, pytest must be able to delete it.
    real.extra = extra
    for folder, _, files in os.walk(base):
        for path in (folder, *(os.path.join(folder, n) for n in files)):
            if not real.is_link(path):
                real.apply(path, None)


def protect(home, installed=True):
    said = []
    args = types.SimpleNamespace(config_dir=str(home), installed=installed,
                                 default_dir=False)
    moved = secretspace_setup.windows_config_dir(FakeSystem(), said.append, args)
    return moved, "\n".join(said)


def expected(real, service):
    want = {"SY": "FA", "BA": "FA"}
    if service:
        want["LS"] = service
    for sid, access in real.extra:
        want[sid] = access
    return want


@windows
def test_real_rights_after_an_upgrade(program_data, real):
    home = program_data / "SecretSpace Server"
    deep = home / "store" / "_v2" / "sessions"
    deep.mkdir(parents=True)
    (home / "logs").mkdir()
    for path in (home / "sync.env", home / "token", deep / "s.json"):
        path.write_text("x")
    # As it was: every user may read it and add to it.
    assert "WD,AD" in icacls(deep)
    assert "S-1-5-32-545" in rights(deep)[0] or ";BU)" in rights(deep)[0]
    # And someone gave themself more.
    icacls(home / "token", "/grant", "*S-1-1-0:F")

    protect(home)
    for path, service in ((home, READS), (home / "sync.env", READS),
                          (home / "token", READS), (home / "store", MODIFIES),
                          (deep, MODIFIES), (deep / "s.json", MODIFIES),
                          (home / "logs", MODIFIES), (home / "backups", MODIFIES)):
        sddl, found = rights(path)
        assert {sid: found[sid].lower() for sid in found} == {
            sid: access.lower() for sid, access in
            expected(real, service).items()}, (path, sddl)
        # Only the top and the folders the server writes in stand alone.
        alone = path in (home, home / "store", home / "logs", home / "backups")
        assert ("D:P" in sddl) is alone, (path, sddl)
        assert (";OICIID;" in sddl or ";ID;" in sddl) is not alone, (path, sddl)
    # What is made later inherits the same, and only that.
    (deep / "later.json").write_text("x")
    assert set(rights(deep / "later.json")[1]) == set(expected(real, MODIFIES))


@windows
def test_real_someone_without_a_rule_cannot_add_or_read_a_file(program_data, real):
    """This process itself, once the extra rule is gone: as an ordinary user
    of the PC (an administrator's token has the rights of its group)."""
    if not real.extra:
        pytest.skip("runs as administrator")
    home = program_data / "SecretSpace Server"
    home.mkdir()
    (home / "token").write_text("x")
    (home / "planted").write_text("anyone could")
    protect(home)
    real.extra = ()
    for path in (home / "token", home):
        real.apply(path, READS, "file" if path.name == "token" else "own")
    with pytest.raises(PermissionError):
        (home / "forged").write_text("x")
    with pytest.raises(PermissionError):
        (home / "token").read_text()
    with pytest.raises(PermissionError):
        os.listdir(home)


@windows
def test_real_a_junction_is_removed_and_what_it_leads_to_is_left_alone(
        program_data, real, monkeypatch, tmp_path):
    outside = tmp_path / "System32"
    outside.mkdir()
    (outside / "important.dll").write_text("x")
    before = rights(outside), rights(outside / "important.dll")
    home = program_data / "SecretSpace Server"
    (home / "store" / "_v2").mkdir(parents=True)
    link = home / "store" / "_v2" / "vaults"
    subprocess.run(["cmd", "/c", "mklink", "/J", str(link), str(outside)],
                   check=True, capture_output=True)
    assert real.is_link(str(link)) and not real.is_link(str(home))
    with pytest.raises(OSError):
        real.apply(str(link), MODIFIES)
    owner = type(real).owner
    monkeypatch.setattr(type(real), "owner", lambda self, path: SOMEONE
                        if str(path) == str(link) else owner(self, path))
    _, said = protect(home)
    assert not os.path.lexists(link) and "a link that another user made" in said
    assert (rights(outside), rights(outside / "important.dll")) == before


@windows
@pytest.mark.parametrize("installed", [False, True])
def test_real_the_folder_itself_as_a_junction(program_data, real, monkeypatch,
                                              tmp_path, installed):
    outside = tmp_path / "theirs"
    outside.mkdir()
    (outside / "sync.env").write_text("x")
    before = rights(outside)
    home = program_data / "SecretSpace Server"
    subprocess.run(["cmd", "/c", "mklink", "/J", str(home), str(outside)],
                   check=True, capture_output=True)
    owner = type(real).owner
    links = [str(home)]
    monkeypatch.setattr(type(real), "owner", lambda self, path: SOMEONE
                        if str(path) in links and self.is_link(path)
                        else owner(self, path))
    if installed:
        with pytest.raises(SystemExit) as stop:
            protect(home)
        assert "is a link that another user" in str(stop.value)
        os.rmdir(home)
    else:
        assert protect(home, installed=False)[0] is True
        assert not real.is_link(str(home)) and not (home / "sync.env").exists()
        assert "BU" not in rights(home)[1]
    assert rights(outside) == before and (outside / "sync.env").exists()


@windows
def test_real_update_folder_is_for_administrators_only(program_data, real):
    home = program_data / "SecretSpace Server"
    home.mkdir()
    protect(home)
    folder = secretspace_setup.update_folder(str(home))
    assert set(rights(folder)[1]) == set(expected(real, None))
    with open(os.path.join(folder, "x.exe"), "wb") as f:
        f.write(b"MZ")
    assert set(rights(os.path.join(folder, "x.exe"))[1]) == \
        set(expected(real, None))


@windows
def test_real_owner_and_user_are_told(program_data, real, tmp_path):
    assert re.fullmatch(r"S-1-5-[0-9-]+", real.me())
    group = subprocess.run(
        ["powershell", "-NoProfile", "-Command",
         "(Get-LocalGroupMember -SID S-1-5-32-544).SID.Value"],
        capture_output=True, text=True).stdout.split()
    assert group and real.admins() == set(group)
    path = tmp_path / "mine"
    path.write_text("x")
    assert real.owner(str(path)) in (real.me(), "S-1-5-32-544")
    assert real.owner(str(tmp_path / "missing")) == ""
    assert secretspace_setup._trusted_owner(str(path))
    assert not secretspace_setup._trusted_owner(str(tmp_path / "missing"))
