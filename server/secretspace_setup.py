#!/usr/bin/env python3
"""
SecretSpace sync server setup -- where it listens, its token, its firewall rule.

Linux (systemd):
    sudo python3 secretspace_setup.py              # ask, then write the settings
    sudo python3 secretspace_setup.py new-token    # replace the token
    sudo python3 secretspace_setup.py show-token   # print the token
    sudo python3 secretspace_setup.py tls          # turn HTTPS on (below)
    sudo python3 secretspace_setup.py migrate      # move an install from
                                                   # before the rename (below)
    sudo python3 secretspace_setup.py admin password NAME | remove NAME | list
    sudo python3 secretspace_setup.py admin port N | networks CIDRS|default
    sudo python3 secretspace_setup.py log [--addresses full|short|off]
                                          [--days N]
    sudo python3 secretspace_setup.py public-urls [URLS|none]

Windows (SecretSpace-Server-Installer.exe runs the first one for you):
    SecretSpace-Server-Setup.exe [setup] | new-token | show-token | remove
    SecretSpace-Server-Setup.exe admin password NAME | remove NAME | list
    SecretSpace-Server-Setup.exe admin port N | networks CIDRS|default
    SecretSpace-Server-Setup.exe log [--addresses full|short|off] [--days N]
    SecretSpace-Server-Setup.exe public-urls [URLS|none]

`setup` asks which address to listen on (listing this machine's networks)
and which port, writes them to sync.env, creates the token if there is none
yet, and opens the port in the firewall for the networks it serves -- plus
any other addresses you name, such as a PC on a network this machine is not
on (`--allow-from 192.168.0.1`):

- Linux: sync.env is /etc/secretspace/sync.env, which the systemd unit loads.
  The firewall rule is added when ufw is on; ufw is never switched on from
  here, because doing that over SSH without an SSH rule locks you out.
- Windows: everything lives in %ProgramData%\\SecretSpace Server. A Windows
  Firewall rule and a Task Scheduler task (at startup, as LOCAL SERVICE)
  are created or replaced, and the server is (re)started.

The token is the sign-up code: whoever has it can make an account here, until
an admin makes another code (or closes sign-up) on the admin web page. After
that it opens nothing. Devices that already sync never need it.

`new-token` writes a fresh token, restarts the server and prints the new
value. Accounts and devices are not affected.

`tls` turns HTTPS on: it makes a certificate for the addresses this server
is reached at (with `openssl`), keeps it beside the token, and restarts the
server. Each device then uses https:// and that certificate file, which the
app pins -- so a machine pretending to be the server is refused. `tls off`
goes back to plain HTTP; `tls show` says what is in use.

`migrate` is for a server installed while the project was still called
PassMan: it gives the folders, the service, its user and the settings the
current names. The port, the token and the vaults stay as they are, so no PC
needs a new setting. `migrate --dry-run` only shows what it would do;
`migrate --undo` puts the old names back. On Windows the installer does the
same by itself.

`admin` looks after the server admin web page (DESIGN-ADMIN-WEB.md):
`admin password NAME` sets the password of the web admin NAME (asked twice;
<store>/_v2/admin_web.json holds a scrypt hash), `admin remove NAME` takes
one away, `admin list` shows them. Web admins are not SecretSpace accounts.
`admin port N` moves the page (443 by default, 0 turns it off) and `admin
networks` says who may open it (the private ranges by default).

`log` says what the server's logs keep, or changes it: the addresses the
devices connect from (`--addresses` full, short or off) and for how many days
the lines of the audit logs stay (`--days`, 0 = no limit, the default). Both
restart the server.

`public-urls` is for a server behind a reverse proxy: the addresses the apps
use (https://pass.example.com), comma-separated. A login is good for one
server only, and the server cannot see the proxy's certificate, so it goes by
these. `none` clears them, nothing shows them. It restarts the server.

`admin-helper` is the privileged helper of that page, run by the system:
on Linux the secretspace-admin-helper service, on a Unix socket only the
service account may open; on Windows the SecretSpace Admin Helper task
(SYSTEM), reading request files from a protected folder. It takes only the
actions of secretspace_server.check_helper_request, and runs them as the
commands of this file.

Standard library only, like the server.
"""

import os
import re
import sys
import json
import time
import shutil
import socket
import stat
import struct
import getpass
import hashlib
import secrets
import argparse
import ipaddress
import subprocess
import urllib.request

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import secretspace_server                                       # noqa: E402
from secretspace_server import (DEFAULT_PORT, ENV_PREFIX,       # noqa: E402
                                LEGACY_ENV_PREFIX, write_atomic)

SERVICE = "secretspace-sync"
SERVICE_USER = "secretspace"
#: Linux: where the program, its settings and its vaults live.
PROGRAM_DIR = "/opt/secretspace"
CONFIG_DIR = "/etc/secretspace"
DATA_DIR = "/var/lib/secretspace"
UNIT_DIR = "/etc/systemd/system"
SERVER_FILE = "secretspace_server.py"

#: Windows: the scheduled task, the firewall rule group and their names.
TASK_NAME = "SecretSpace Sync Server"
FIREWALL_GROUP = "SecretSpace Sync Server"
WINDOWS_DIR = "SecretSpace Server"

# The project was called PassMan until November 2026. These are an install's
# names from then: `migrate` (and the Windows installer) move one to the
# names above. Nothing is ever created under them.
LEGACY_SERVICE = "passman-sync"
LEGACY_SERVICE_USER = "passman"
LEGACY_PROGRAM_DIR = "/opt/passman"
LEGACY_CONFIG_DIR = "/etc/passman"
LEGACY_DATA_DIR = "/var/lib/passman"
LEGACY_PROGRAM_FILES = ("passman_server.py", "passman_setup.py")
LEGACY_TASK_NAME = "PassMan Sync Server"
LEGACY_FIREWALL_GROUP = "PassMan Sync Server"
LEGACY_WINDOWS_DIR = "PassMan Server"
#: Well-known SIDs, so icacls works on any Windows display language.
SID_SYSTEM = "*S-1-5-18"
SID_LOCAL_SERVICE = "*S-1-5-19"
SID_ADMINS = "*S-1-5-32-544"

#: The service runs as an unprivileged user, which cannot bind below 1024.
MIN_PORT = 1024

ALL_NETWORKS = "0.0.0.0"
LOCALHOST = "127.0.0.1"

#: sync.env keys, without their prefix. ALLOW_FROM is the extra addresses
#: let through the firewall: only the setup (and the admin page, to show
#: them) reads it. ADMIN_PORT and ADMIN_NETWORKS are the admin web page's,
#: LOG_ADDRESSES and LOG_DAYS say what the logs keep, PUBLIC_URLS where the
#: apps reach a server behind a reverse proxy.
ADMIN_KEYS = ("ADMIN_PORT", "ADMIN_NETWORKS")
LOG_KEYS = ("LOG_ADDRESSES", "LOG_DAYS")
URL_KEYS = ("PUBLIC_URLS",)
SETTING_KEYS = ("HOST", "PORT", "ALLOW_FROM", "CERT", "KEY", *ADMIN_KEYS,
                *LOG_KEYS, *URL_KEYS)
ALLOW_KEY = ENV_PREFIX + "ALLOW_FROM"
#: What clears the list, typed at the question or given to --allow-from.
NONE_WORDS = ("-", "none")


def default_platform():
    return "windows" if os.name == "nt" else "linux"


def default_config_dir(platform):
    if platform == "windows":
        base = os.environ.get("ProgramData", r"C:\ProgramData")
        return os.path.join(base, WINDOWS_DIR)
    return CONFIG_DIR


def legacy_config_dir(platform):
    """Where an install from before the rename keeps its settings."""
    if platform == "windows":
        base = os.environ.get("ProgramData", r"C:\ProgramData")
        return os.path.join(base, LEGACY_WINDOWS_DIR)
    return LEGACY_CONFIG_DIR


def _run(cmd):
    """subprocess.run that never raises for a missing program."""
    try:
        return subprocess.run(cmd, capture_output=True, text=True,
                              creationflags=getattr(
                                  subprocess, "CREATE_NO_WINDOW", 0))
    except OSError:
        return None


def ok(result):
    return result is not None and result.returncode == 0


def ps_quote(text):
    """A PowerShell single-quoted string literal: nothing inside expands."""
    return "'" + str(text).replace("'", "''") + "'"


def powershell(script):
    return ["powershell", "-NoProfile", "-NonInteractive",
            "-ExecutionPolicy", "Bypass", "-Command", script]


# ---------------------------------------------------------------------------
# This machine's networks
# ---------------------------------------------------------------------------
def list_addresses(run=_run, platform="linux"):
    """
    This machine's IPv4 addresses as (interface, address, prefix length),
    loopback and link-local excluded. Empty when the system cannot be asked.
    """
    if platform == "windows":
        result = run(powershell(
            "ConvertTo-Json -Compress -InputObject @(Get-NetIPAddress "
            "-AddressFamily IPv4 | Select-Object InterfaceAlias, IPAddress, "
            "PrefixLength)"))
        rows = _json_list(result)
        raw = [(r.get("InterfaceAlias", "?"), r.get("IPAddress"),
                r.get("PrefixLength", 32)) for r in rows]
    else:
        result = run(["ip", "-j", "-4", "addr", "show"])
        raw = []
        for link in _json_list(result):
            for info in link.get("addr_info", []):
                raw.append((link.get("ifname", "?"), info.get("local"),
                            info.get("prefixlen", 32)))
    found = []
    for ifname, address, prefix in raw:
        if not address or address.startswith(("127.", "169.254.")):
            continue
        found.append((ifname, address, int(prefix)))
    return found


def _json_list(result):
    if not ok(result):
        return []
    try:
        data = json.loads(result.stdout or "[]")
    except ValueError:
        return []
    return data if isinstance(data, list) else [data]


def networks_for(host, addresses):
    """(address the PCs use, network to let in) for each network served."""
    if host == ALL_NETWORKS:
        return [(a, ipaddress.ip_interface(f"{a}/{p}").network)
                for _, a, p in addresses]
    if host == LOCALHOST:
        return []
    prefix = next((p for _, a, p in addresses if a == host), 24)
    return [(host, ipaddress.ip_interface(f"{host}/{prefix}").network)]


# ---------------------------------------------------------------------------
# Settings file and token
# ---------------------------------------------------------------------------
def read_env(path):
    """KEY=value lines of an env file as a dict; {} if it does not exist."""
    values = {}
    try:
        with open(path, encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if line and not line.startswith("#") and "=" in line:
                    key, value = line.split("=", 1)
                    values[key.strip()] = value.strip()
    except FileNotFoundError:
        pass
    return values


def read_settings(path):
    """
    sync.env as {"HOST", "PORT", "ALLOW_FROM"} (those that are set). A file
    written before the rename has the old prefix on its keys; it reads the
    same, and the next write gives it the current ones.
    """
    values = read_env(path)
    found = {}
    for key in SETTING_KEYS:
        value = values.get(ENV_PREFIX + key, values.get(LEGACY_ENV_PREFIX + key))
        if value is not None:
            found[key] = value
    return found


def render_env(host, port, allow=(), prefix=ENV_PREFIX, tls=None, admin=None):
    """sync.env. ``tls``: (certificate, key) when HTTPS is on. ``admin``:
    the admin page's settings, the logs' and the public addresses that are
    set (admin_of)."""
    text = ("# SecretSpace sync server -- written by its setup.\n"
            "# Change it by running the setup again.\n"
            f"{prefix}HOST={host}\n"
            f"{prefix}PORT={port}\n")
    if allow:
        text += (f"# Also let through the firewall (the server ignores "
                 f"this).\n{prefix}ALLOW_FROM={','.join(allow)}\n")
    if tls:
        text += (f"# HTTPS (the setup's `tls` command).\n"
                 f"{prefix}CERT={tls[0]}\n{prefix}KEY={tls[1]}\n")
    for keys, comment in (
            (ADMIN_KEYS, "The admin web page (the setup's `admin "
                         "port|networks`)."),
            (LOG_KEYS, "What the logs keep (the setup's `log`)."),
            (URL_KEYS, "Where the apps reach it, behind a reverse proxy (the "
                       "setup's `public-urls`).")):
        lines = [f"{prefix}{k}={admin[k]}\n" for k in keys
                 if (admin or {}).get(k)]
        if lines:
            text += f"# {comment}\n" + "".join(lines)
    return text


def admin_of(settings):
    """The admin page's settings, the logs' and the public addresses in
    read_settings, to write back."""
    return {k: settings[k] for k in (*ADMIN_KEYS, *LOG_KEYS, *URL_KEYS)
            if settings.get(k)}


def admin_port_of(settings):
    """The admin page's port (443 unless set; 0 = off)."""
    try:
        return int(settings.get("ADMIN_PORT") or
                   secretspace_server.DEFAULT_ADMIN_PORT)
    except ValueError:
        return 0


def tls_of(settings):
    """(certificate, key) from read_settings, or None."""
    if settings.get("CERT") and settings.get("KEY"):
        return settings["CERT"], settings["KEY"]
    return None


def check_allow(text):
    """
    Extra addresses to let in, from "192.168.0.1, 10.20.0.0/24": a list of
    addresses and networks, or a message. One address stays one address
    (no /32), so it matches a rule typed by hand. Everyone (/0) is refused:
    that is what the firewall is there to stop.
    """
    text = (text or "").strip()
    if text.lower() in NONE_WORDS or not text:
        return [], None
    found = []
    for part in text.replace(" ", ",").split(","):
        if not part:
            continue
        try:
            if "/" in part:
                net = ipaddress.IPv4Network(part, strict=False)
                item = str(net.network_address if net.prefixlen == 32
                           else net)
            else:
                item = str(ipaddress.IPv4Address(part))
        except ValueError:
            return None, f"{part!r} is not an IPv4 address or network."
        if item.endswith("/0"):
            return None, f"{part} would let everyone in; name the networks."
        if item not in found:
            found.append(item)
    return found, None


def check_port(text):
    """The port as an int, or a message saying what is wrong with it."""
    try:
        port = int(text)
    except ValueError:
        return None, f"{text!r} is not a number."
    if not MIN_PORT <= port <= 65535:
        return None, (f"Use a port from {MIN_PORT} to 65535 (the service "
                      f"runs without admin rights, so it cannot use lower "
                      f"ones).")
    return port, None


def check_host(text, addresses):
    """The address, or a message. One the machine does not have is refused:
    the service would fail to start on it."""
    try:
        ip = ipaddress.IPv4Address(text)
    except ValueError:
        return None, f"{text!r} is not an IPv4 address."
    own = {a for _, a, _ in addresses}
    if str(ip) not in (ALL_NETWORKS, LOCALHOST) and addresses \
            and str(ip) not in own:
        return None, (f"This machine does not have {ip}; the service would "
                      f"not start on it.")
    return str(ip), None


def port_in_use(host, port):
    """True when something already listens there (bind test, IPv4)."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        try:
            s.bind((host, port))
        except OSError:
            return True
    return False


def choose_host(ask, say, addresses, current):
    say("Which network should the server listen on?")
    choices = [(ALL_NETWORKS, "every network this machine is on")]
    choices += [(a, f"{ifname} only ({a}/{prefix})")
                for ifname, a, prefix in addresses]
    choices.append((LOCALHOST, "this machine only (for testing)"))
    default = 1
    for i, (address, label) in enumerate(choices, 1):
        mark = ""
        if address == current:
            default, mark = i, "  <- current"
        say(f"  {i}) {address:<15}  {label}{mark}")
    say("  or type another address of this machine")
    while True:
        answer = ask(f"Choice [{default}]: ").strip() or str(default)
        if answer.isdigit() and 1 <= int(answer) <= len(choices):
            return choices[int(answer) - 1][0]
        host, problem = check_host(answer, addresses)
        if host:
            return host
        say(problem)


def choose_port(ask, say, current):
    while True:
        answer = ask(f"Port the PCs connect on [{current}]: ").strip()
        port, problem = check_port(answer or str(current))
        if port:
            return port
        say(problem)


def choose_allow(ask, say, current):
    """Extra addresses; Enter keeps the current ones, - clears them."""
    say("Let in any other addresses? For a PC on a network this machine is "
        "not on, e.g. 192.168.0.1 or 10.20.0.0/24; comma-separated, - for "
        "none.")
    shown = ",".join(current) or "none"
    while True:
        answer = ask(f"Also let in [{shown}]: ").strip()
        if not answer:
            return list(current)
        allow, problem = check_allow(answer)
        if allow is not None:
            return allow
        say(problem)


def _own_file(path):
    """
    Give the file (or folder) to the service user, where there is one
    (Linux). Never through a link: root runs this in folders the service may
    write, and a link put there would hand it a file of the system. The same
    goes for a second name (hard link) of one.
    """
    try:
        import pwd
        entry = pwd.getpwnam(SERVICE_USER)
    except (ImportError, KeyError):
        return False
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK |
                     os.O_CLOEXEC)
    except OSError as e:
        sys.exit(f"{path} is not a file of the server's own ({e.strerror}): "
                 "its owner was not changed. Look at what it is.")
    try:
        info = os.fstat(fd)
        if not stat.S_ISDIR(info.st_mode) and not (
                stat.S_ISREG(info.st_mode) and info.st_nlink == 1):
            sys.exit(f"{path} is not a plain file with one name: its owner "
                     "was not changed. Look at what it is.")
        os.fchown(fd, entry.pw_uid, entry.pw_gid)
    finally:
        os.close(fd)
    return True


def write_token(path, platform="linux", run=_run):
    """A new random token, written atomically and readable by the service
    account (and administrators) only. Returns it."""
    token = secrets.token_urlsafe(32)
    write_atomic(path, (token + "\n").encode())
    if platform == "windows":
        run(["icacls", path, "/inheritance:r", "/grant:r",
             f"{SID_SYSTEM}:F", f"{SID_ADMINS}:F", f"{SID_LOCAL_SERVICE}:R"])
    else:
        os.chmod(path, 0o600)
        _own_file(path)
    return token


def read_token(path):
    try:
        with open(path, encoding="utf-8") as f:
            return f.read().strip()
    except FileNotFoundError:
        return None


# ---------------------------------------------------------------------------
# Linux: systemd and ufw
# ---------------------------------------------------------------------------
def restart_service(run=_run):
    """
    Restart the systemd service if it is running. Returns what happened, as
    text. Never starts one that was not running: a first setup still goes
    through `systemctl enable --now` in the README.
    """
    if not shutil.which("systemctl"):
        return "No systemd here; restart the server yourself."
    state = run(["systemctl", "is-active", SERVICE])
    if state is None or state.stdout.strip() != "active":
        return f"{SERVICE} is not running; nothing to restart."
    result = run(["systemctl", "restart", SERVICE])
    if not ok(result):
        return (f"Could not restart {SERVICE}: "
                f"{(result.stderr if result else '').strip()}\n"
                f"Run: sudo systemctl restart {SERVICE}")
    return f"Restarted {SERVICE}."


def ufw_active(run=_run):
    if not shutil.which("ufw"):
        return False
    result = run(["ufw", "status"])
    return ok(result) and "Status: active" in result.stdout


def ufw_rule(network, port):
    return ["from", str(network), "to", "any", "port", str(port),
            "proto", "tcp"]


def firewall_linux(run, say, new_networks, port, old_networks, old_port):
    """
    Allow the served networks and the extra addresses through ufw -- but
    only if ufw is on. Rules the setup made for the old values go; rules
    made by hand are left alone, unless they are for an address that the
    setup was once given as an extra.
    """
    if not ufw_active(run):
        if new_networks:
            say("ufw is not active, so no firewall rule was added. To limit "
                "who can connect, see README.md step 4:")
            for network in new_networks:
                say("    sudo ufw allow " + " ".join(ufw_rule(network, port)))
        return
    keep = {(str(n), port) for n in new_networks}
    for network in old_networks:
        if (str(network), old_port) not in keep:
            run(["ufw", "delete", "allow", *ufw_rule(network, old_port)])
            say(f"Firewall: removed the rule for {network} port {old_port}.")
    for network in new_networks:
        result = run(["ufw", "allow", *ufw_rule(network, port)])
        say(f"Firewall: allowed {network} to port {port}." if ok(result) else
            f"Firewall: could not add the rule for {network}: "
            f"{(result.stderr if result else '').strip()}")


def admin_ufw_sources(settings):
    """
    (networks, port, refused) for the admin page's ufw rules from sync.env:
    the admin_networks of a page that is on, without the loopback ranges
    (ufw lets this machine in already). ``refused``: a network that is
    everyone (/0) -- never a firewall rule.
    """
    port = admin_port_of(settings)
    if not port or settings.get("HOST") == LOCALHOST:
        return [], 0, []
    try:
        networks = secretspace_server.parse_admin_networks(
            settings.get("ADMIN_NETWORKS", ""))
    except ValueError:
        return [], 0, []
    keep, refused = [], []
    for network in networks:
        if network.prefixlen == 0:
            refused.append(network)
        elif not network.is_loopback:
            keep.append(network)
    return keep, port, refused


def firewall_admin_linux(run, say, new_settings, old_settings):
    """
    The admin page's port through ufw for each of its admin_networks, the
    way firewall_linux does it for the sync port: only when ufw is on (else
    the commands are only said), the rules made for the old port or
    networks go, and ufw itself skips a rule it already has. Never for
    everyone.
    """
    new, port, refused = admin_ufw_sources(new_settings)
    old, old_port, _ = admin_ufw_sources(old_settings)
    for network in refused:
        say(f"Firewall: {network} in admin_networks is everyone; no rule "
            f"opens the admin page to it. Name the networks instead.")
    if new or old:
        firewall_linux(run, say, new, port, old, old_port)


# ---------------------------------------------------------------------------
# Windows: Task Scheduler and Windows Firewall
# ---------------------------------------------------------------------------
#: The frozen server, next to SecretSpace-Server-Setup.exe in the install
#: folder.
SERVER_EXE = "SecretSpace-Server.exe"


def server_command(frozen=None, executable=None):
    """
    (program, arguments before ours) that start the server. Frozen, that is
    SecretSpace-Server.exe beside whichever exe is running this -- the setup
    exe must not put itself in the startup task.
    """
    frozen = getattr(sys, "frozen", False) if frozen is None else frozen
    executable = executable or sys.executable
    if frozen:
        return os.path.join(os.path.dirname(executable), SERVER_EXE), []
    return executable, [os.path.join(os.path.dirname(
        os.path.abspath(__file__)), SERVER_FILE)]


def task_arguments(config_dir, host, port, prefix=(), tls=None, admin=None):
    admin = admin or {}
    return subprocess.list2cmdline([
        *prefix, "--host", host, "--port", str(port),
        "--store", os.path.join(config_dir, "store"),
        "--token-file", os.path.join(config_dir, "token"),
        "--log-file", os.path.join(config_dir, "logs", "server.log"),
        "--retry-bind", "10",
        "--settings", os.path.join(config_dir, "sync.env"),
        *(["--cert", tls[0], "--key", tls[1]] if tls else []),
        *(["--admin-port", str(admin["ADMIN_PORT"])]
          if admin.get("ADMIN_PORT") else []),
        *(["--admin-networks", admin["ADMIN_NETWORKS"]]
          if admin.get("ADMIN_NETWORKS") else []),
        *(["--log-addresses", admin["LOG_ADDRESSES"]]
          if admin.get("LOG_ADDRESSES") else []),
        *(["--log-days", str(admin["LOG_DAYS"])]
          if admin.get("LOG_DAYS") else []),
        *(["--public-urls", admin["PUBLIC_URLS"]]
          if admin.get("PUBLIC_URLS") else [])])


def register_task(run, program, arguments):
    """Create or replace the startup task: LOCAL SERVICE, no time limit."""
    return run(powershell(
        f"$a = New-ScheduledTaskAction -Execute {ps_quote(program)} "
        f"-Argument {ps_quote(arguments)}; "
        "$t = New-ScheduledTaskTrigger -AtStartup; "
        "$s = New-ScheduledTaskSettingsSet -ExecutionTimeLimit "
        "([TimeSpan]::Zero) -AllowStartIfOnBatteries "
        "-DontStopIfGoingOnBatteries -StartWhenAvailable "
        "-RestartCount 999 -RestartInterval (New-TimeSpan -Minutes 1); "
        "$p = New-ScheduledTaskPrincipal -UserId 'NT AUTHORITY\\LOCAL "
        "SERVICE' -LogonType ServiceAccount; "
        f"Register-ScheduledTask -TaskName {ps_quote(TASK_NAME)} -Action $a "
        "-Trigger $t -Settings $s -Principal $p -Force | Out-Null"))


def restart_task(run):
    run(powershell(f"Stop-ScheduledTask -TaskName {ps_quote(TASK_NAME)} "
                   "-ErrorAction SilentlyContinue"))
    result = run(powershell(f"Start-ScheduledTask -TaskName "
                            f"{ps_quote(TASK_NAME)}"))
    return ok(result)


def firewall_windows(run, host, port, addresses, allow=(), admin_port=0):
    """
    Replace SecretSpace's inbound rules and say what they allow. Every
    network means LocalSubnet -- the networks this PC is on, whichever they
    are today -- and one network means just that range; the extra addresses
    are added to either. The admin page's port (``admin_port``, 0 = off)
    gets a rule of its own for LocalSubnet only. This machine only needs no
    rule at all.
    """
    remove = (f"Remove-NetFirewallRule -Group {ps_quote(FIREWALL_GROUP)} "
              "-ErrorAction SilentlyContinue")
    if host == LOCALHOST:
        run(powershell(remove))
        return "Firewall: no rule needed for this machine only."
    if host == ALL_NETWORKS:
        remote, label = "LocalSubnet", "the networks this PC is on"
    else:
        remote = label = str(networks_for(host, addresses)[0][1])
    remotes = [remote, *allow]
    if allow:
        label += " and " + ", ".join(allow)
    admin_rule = ""
    if admin_port:
        admin_rule = (
            f"; New-NetFirewallRule -DisplayName "
            f"{ps_quote(f'SecretSpace Admin Page (TCP {int(admin_port)})')} "
            f"-Group {ps_quote(FIREWALL_GROUP)} -Direction Inbound -Action "
            f"Allow -Protocol TCP -LocalPort {int(admin_port)} -RemoteAddress "
            "'LocalSubnet' -Profile Any | Out-Null")
    result = run(powershell(
        f"{remove}; New-NetFirewallRule -DisplayName "
        f"{ps_quote(f'{TASK_NAME} (TCP {port})')} "
        f"-Group {ps_quote(FIREWALL_GROUP)} -Direction Inbound -Action Allow "
        f"-Protocol TCP -LocalPort {int(port)} -RemoteAddress "
        f"{','.join(ps_quote(r) for r in remotes)} -Profile Any | Out-Null"
        f"{admin_rule}"))
    if ok(result):
        return (f"Firewall: allowed {label} to TCP port {port}" +
                (f", and the local networks to the admin page (TCP "
                 f"{int(admin_port)})." if admin_port else "."))
    return (f"Firewall: could not add the rule: "
            f"{(result.stderr if result else '').strip()}")


# ---------------------------------------------------------------------------
# Windows: who may touch %ProgramData%\\SecretSpace Server
# ---------------------------------------------------------------------------
# Every user of the PC may create files and folders in %ProgramData%, and
# what is created there hands that right on. So without rights of its own the
# server's folder takes files from anyone (a login nobody made, a web admin
# nobody added), and someone can make the folder before the server is
# installed and stay its owner. The setup therefore gives it an owner and
# rights that come from nowhere else, at every install and upgrade:
# SYSTEM and administrators everything, the server (LOCAL SERVICE) reading,
# and changing only what is in WRITABLE. Nobody else anything.

#: The folders the server writes in.
WRITABLE = ("store", "logs", "backups", secretspace_server.HELPER_REQUESTS)
#: Rights of LOCAL SERVICE, as in an SDDL string.
READS, MODIFIES = "0x1200a9", "0x1301bf"
#: Owners whose files are taken as the server's: SYSTEM, the Administrators
#: group and TrustedInstaller (and whoever runs the setup, and each user in
#: the Administrators group: a certificate they copied in stays in use).
TRUSTED_OWNERS = {
    "S-1-5-18", "S-1-5-32-544",
    "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464"}
LOCAL_SERVICE = "S-1-5-19"
#: Files that decide who gets in or what is run. One that another user made
#: is not used: it is renamed, and the setup makes its own.
DECIDING = ("sync.env", "token", "server.key", "server.crt",
            os.path.join("store", secretspace_server.V2_DIR,
                         secretspace_server.ADMIN_WEB_FILE),
            os.path.join("store", secretspace_server.V2_DIR,
                         secretspace_server.SIGNUP_FILE))


class WindowsSecurity:
    """Owner and access rights of files and folders. Everything goes by a
    handle on the thing itself, never through a link (a junction or a
    symbolic link), and one item at a time: nothing is passed on to what a
    folder holds by Windows itself, which could leave the folder that way."""

    #: The owner everything gets: the Administrators group.
    owner_sid = "BA"
    #: More access rules, each as (SID, rights); only the tests use it.
    extra = ()

    def __init__(self):
        self._dlls = self._admins = None

    def _load(self):
        if self._dlls is None:
            import ctypes
            from ctypes import wintypes as w
            k = ctypes.WinDLL("kernel32", use_last_error=True)
            a = ctypes.WinDLL("advapi32", use_last_error=True)
            pointer = ctypes.c_void_p
            k.CreateFileW.argtypes = [w.LPCWSTR, w.DWORD, w.DWORD, pointer,
                                      w.DWORD, w.DWORD, w.HANDLE]
            k.CreateFileW.restype = w.HANDLE
            k.CloseHandle.argtypes = [w.HANDLE]
            k.GetCurrentProcess.restype = w.HANDLE
            k.LocalFree.argtypes = [pointer]
            a.ConvertStringSecurityDescriptorToSecurityDescriptorW.argtypes = [
                w.LPCWSTR, w.DWORD, ctypes.POINTER(pointer), pointer]
            a.SetKernelObjectSecurity.argtypes = [w.HANDLE, w.DWORD, pointer]
            a.GetKernelObjectSecurity.argtypes = [
                w.HANDLE, w.DWORD, pointer, w.DWORD, ctypes.POINTER(w.DWORD)]
            a.GetSecurityDescriptorOwner.argtypes = [
                pointer, ctypes.POINTER(pointer), ctypes.POINTER(w.BOOL)]
            a.ConvertSidToStringSidW.argtypes = [pointer,
                                                 ctypes.POINTER(pointer)]
            a.OpenProcessToken.argtypes = [w.HANDLE, w.DWORD,
                                           ctypes.POINTER(w.HANDLE)]
            a.GetTokenInformation.argtypes = [
                w.HANDLE, ctypes.c_int, pointer, w.DWORD,
                ctypes.POINTER(w.DWORD)]
            a.LookupPrivilegeValueW.argtypes = [w.LPCWSTR, w.LPCWSTR, pointer]
            a.AdjustTokenPrivileges.argtypes = [
                w.HANDLE, w.BOOL, pointer, w.DWORD, pointer, pointer]
            self._dlls = ctypes, w, k, a
            self._enable_privileges()
        return self._dlls

    def _enable_privileges(self):
        """An administrator may change the owner and rights of anything, also
        where its rules say otherwise; these privileges turn that on."""
        ctypes, w, k, a = self._dlls
        token = w.HANDLE()
        # TOKEN_QUERY | TOKEN_ADJUST_PRIVILEGES
        if not a.OpenProcessToken(k.GetCurrentProcess(), 0x28,
                                  ctypes.byref(token)):
            return
        for name in ("SeRestorePrivilege", "SeTakeOwnershipPrivilege",
                     "SeBackupPrivilege"):
            luid = (w.DWORD * 2)()
            if a.LookupPrivilegeValueW(None, name, luid):
                wanted = (w.DWORD * 4)(1, luid[0], luid[1], 2)   # 2: enabled
                a.AdjustTokenPrivileges(token, False, wanted, 0, None, None)
        k.CloseHandle(token)

    def _sid_text(self, sid) -> str:
        ctypes, _, k, a = self._dlls
        text = ctypes.c_void_p()
        if not a.ConvertSidToStringSidW(sid, ctypes.byref(text)):
            raise ctypes.WinError(ctypes.get_last_error())
        try:
            return ctypes.wstring_at(text)
        finally:
            k.LocalFree(text)

    def me(self) -> str:
        """The SID of the user this runs as."""
        ctypes, w, k, a = self._load()
        token, size = w.HANDLE(), w.DWORD()
        if not a.OpenProcessToken(k.GetCurrentProcess(), 0x8,
                                  ctypes.byref(token)):
            raise ctypes.WinError(ctypes.get_last_error())
        try:
            a.GetTokenInformation(token, 1, None, 0, ctypes.byref(size))
            data = ctypes.create_string_buffer(size.value)
            if not a.GetTokenInformation(token, 1, data, size,
                                         ctypes.byref(size)):
                raise ctypes.WinError(ctypes.get_last_error())
            return self._sid_text(ctypes.cast(
                data, ctypes.POINTER(ctypes.c_void_p))[0])
        finally:
            k.CloseHandle(token)

    def admins(self) -> set:
        """The SIDs of who is in this PC's Administrators group."""
        if self._admins is not None:
            return self._admins
        ctypes, w, k, a = self._load()
        self._admins = set()
        group = ctypes.create_unicode_buffer(256)
        domain = ctypes.create_unicode_buffer(256)
        kind, use = w.DWORD(256), w.DWORD()
        size = w.DWORD(256)
        # The group's name differs by language; its SID, S-1-5-32-544, not.
        sid = (ctypes.c_ubyte * 16)(1, 2, 0, 0, 0, 0, 0, 5, 32, 0, 0, 0,
                                    0x20, 2, 0, 0)
        if not a.LookupAccountSidW(
                None, ctypes.byref(sid), group, ctypes.byref(size), domain,
                ctypes.byref(kind), ctypes.byref(use)):
            return self._admins
        net = ctypes.WinDLL("netapi32")
        net.NetApiBufferFree.argtypes = [ctypes.c_void_p]
        found, read, total = ctypes.c_void_p(), w.DWORD(), w.DWORD()
        # Level 0: only the SIDs. -1: all of them at once.
        if net.NetLocalGroupGetMembers(
                None, group, 0, ctypes.byref(found), w.DWORD(0xFFFFFFFF),
                ctypes.byref(read), ctypes.byref(total), None) == 0:
            try:
                sids = ctypes.cast(found, ctypes.POINTER(ctypes.c_void_p))
                self._admins = {self._sid_text(sids[n])
                                for n in range(read.value)}
            finally:
                net.NetApiBufferFree(found)
        return self._admins

    def _open(self, path, access):
        ctypes, w, k, _ = self._load()
        # OPEN_EXISTING; BACKUP_SEMANTICS (folders, and the privileges above)
        # and OPEN_REPARSE_POINT (a link itself, not where it leads).
        handle = k.CreateFileW(os.path.abspath(path), access, 7, None, 3,
                               0x02000000 | 0x00200000, None)
        if handle in (None, w.HANDLE(-1).value):
            raise ctypes.WinError(ctypes.get_last_error())
        return handle

    def owner(self, path) -> str:
        """The SID of the owner, "" when it cannot be told."""
        try:
            ctypes, w, k, a = self._load()
            handle = self._open(path, 0x20000)          # READ_CONTROL
        except OSError:
            return ""
        try:
            size = w.DWORD()
            a.GetKernelObjectSecurity(handle, 1, None, 0, ctypes.byref(size))
            data = ctypes.create_string_buffer(max(size.value, 1))
            sid, defaulted = ctypes.c_void_p(), w.BOOL()
            if not a.GetKernelObjectSecurity(handle, 1, data, size,
                                             ctypes.byref(size)) or \
                    not a.GetSecurityDescriptorOwner(
                        data, ctypes.byref(sid), ctypes.byref(defaulted)):
                return ""
            return self._sid_text(sid)
        except OSError:
            return ""
        finally:
            k.CloseHandle(handle)

    @staticmethod
    def is_link(path) -> bool:
        """A junction or a symbolic link (or anything else that makes Windows
        look elsewhere)."""
        try:
            return bool(getattr(os.lstat(path), "st_file_attributes", 0) &
                        0x400)
        except OSError:
            return False

    def rules(self, service, kind) -> str:
        """The security descriptor, as SDDL. ``service``: what LOCAL SERVICE
        may (READS, MODIFIES, None: nothing). ``kind``: "own" for a folder
        with rights of its own, "dir" and "file" for what inherits them."""
        flags = {"own": "OICI", "dir": "OICIID", "file": "ID"}[kind]
        who = [("SY", "FA"), ("BA", "FA"),
               *([("LS", service)] if service else []), *self.extra]
        return (f"O:{self.owner_sid}D:{'PAI' if kind == 'own' else 'ARAI'}" +
                "".join(f"(A;{flags};{rights};;;{sid})" for sid, rights in who))

    def apply(self, path, service, kind="own") -> None:
        """Owner and rights of one file or folder, replacing all it had.
        OSError when it is a link or cannot be changed."""
        ctypes, _, k, a = self._load()
        descriptor = ctypes.c_void_p()
        if not a.ConvertStringSecurityDescriptorToSecurityDescriptorW(
                self.rules(service, kind), 1, ctypes.byref(descriptor), None):
            raise ctypes.WinError(ctypes.get_last_error())
        try:
            # READ_CONTROL | WRITE_DAC | WRITE_OWNER | FILE_READ_ATTRIBUTES
            handle = self._open(path, 0xE0080)
            try:
                if self.is_link(path):
                    raise OSError(f"{path} is a link")
                # OWNER_ and DACL_SECURITY_INFORMATION
                if not a.SetKernelObjectSecurity(handle, 5, descriptor):
                    raise ctypes.WinError(ctypes.get_last_error())
            finally:
                k.CloseHandle(handle)
        finally:
            k.LocalFree(descriptor)


#: The tests put a stand-in here: nothing they do changes real rights.
windows_security = WindowsSecurity()


def _trusted_owner(path, also=()) -> bool:
    owner = windows_security.owner(path)
    return bool(owner) and (owner in TRUSTED_OWNERS or owner in also or
                            owner == windows_security.me() or
                            owner in windows_security.admins())


def _remove_any(path) -> None:
    """Delete a file, a folder with all in it, or a link (only itself)."""
    if windows_security.is_link(path):
        try:
            os.rmdir(path)                      # a junction, a folder link
        except OSError:
            os.unlink(path)
    elif os.path.isdir(path):
        shutil.rmtree(path)
    else:
        os.unlink(path)


def protect_tree(path, service, note, stamp, inside="") -> None:
    """
    Owner and rights for the folder ``path`` and all it holds, the folder
    first: from then on nobody else can add to it, so what is found in it
    cannot be swapped. ``inside``: where in the server's folder this is.
    ``note(text)`` is told what was found that another user made.
    """
    windows_security.apply(path, service, "own" if not inside or
                           inside in WRITABLE else "dir")
    for name in os.listdir(path):
        item, where = os.path.join(path, name), os.path.join(inside, name)
        trusted = _trusted_owner(item, {LOCAL_SERVICE})
        if windows_security.is_link(item):
            if _trusted_owner(item):    # the server itself makes none
                note(f"{where} is a link: the rights of what it leads to "
                     "were not changed.")
            else:
                _remove_any(item)
                note(f"Removed {where}, a link that another user made.")
            continue
        if not trusted:
            parts = where.split(os.sep)
            if parts[0] == secretspace_server.HELPER_REQUESTS and inside or \
                    parts[:3] == ["store", secretspace_server.V2_DIR,
                                  "sessions"] and len(parts) > 3:
                _remove_any(item)
                note(f"Removed {where}, which another user made.")
                continue
            if where in DECIDING:
                item += f".untrusted-{stamp}"
                os.replace(os.path.join(path, name), item)
                note(f"{where} was made by another user and is not used: "
                     f"renamed to {os.path.basename(item)}.")
            else:
                note(f"{where} was made by another user; it was kept.")
        if os.path.isdir(item):
            protect_tree(item, MODIFIES if where in WRITABLE else service,
                         note, stamp, where)
        else:
            windows_security.apply(item, service, "file")


def windows_config_dir(run, say, args) -> bool:
    """
    Windows, before anything in the server's folder is read: take over an
    install from before the rename, then make sure the folder is the
    administrators' and that nobody else can write in it. A folder that
    another user made is not used for a first install (it is moved aside);
    with ``--installed``, which the installer gives when the server was
    installed before, it holds the vaults and is taken back instead.
    True when a folder was refused: there may be no settings to keep.
    """
    path, installed = args.config_dir, args.installed
    stamp = time.strftime("%Y%m%d-%H%M%S")
    notes = []

    def note(text):
        notes.append(text)
        say(text)

    def move_aside():
        target = f"{path}.untrusted-{stamp}"
        if windows_security.is_link(path):
            _remove_any(path)
            note(f"{path} was a link that another user made: removed.")
        else:
            os.rename(path, target)
            note(f"{path} was made by another user of this PC, not by this "
                 f"setup: moved to {target} and not used.")

    moved = False
    legacy = legacy_config_dir("windows")
    has_legacy = args.default_dir and os.path.isdir(legacy)
    if has_legacy and not installed and (windows_security.is_link(legacy) or
                                         not _trusted_owner(legacy)):
        has_legacy, moved = False, True
        note(f"{legacy} was made by another user of this PC: not used.")
    if os.path.lexists(path) and not _trusted_owner(path):
        if not installed or has_legacy:
            move_aside()
            moved = not has_legacy
        elif windows_security.is_link(path):
            sys.exit(f"{path} is a link that another user of this PC made. "
                     "The server was not started. Move what it leads to into "
                     "a real folder of that name, as administrator, then run "
                     "the installer again.")
        else:
            note(f"{path} belonged to another user of this PC. It is the "
                 "administrators' now; to be safe, replace the token and the "
                 "certificate, and look at the web admins and accounts.")
    if has_legacy:
        migrate_windows(run, say, legacy, path)
    real = path
    if windows_security.is_link(path):
        real = os.path.realpath(path)   # an administrator put it elsewhere
        note(f"{path} is a link to {real}, which is protected instead.")
    elif not os.path.isdir(path):
        os.makedirs(os.path.dirname(path), exist_ok=True)
        os.mkdir(path)                  # fails if someone just made it
    try:
        protect_tree(real, READS, note, stamp)
        # What an update by the admin page before 5.4.0 left.
        if os.path.lexists(os.path.join(real, UPDATE_DIR)):
            _remove_any(os.path.join(real, UPDATE_DIR))
    except OSError as e:
        sys.exit(f"Could not protect {path}: {e}. The server was not "
                 "started, as other users of this PC could change its files.")
    windows_folders(real)
    if notes:                           # an upgrade runs in a hidden window
        try:
            with open(os.path.join(real, "logs", "setup.log"), "a",
                      encoding="utf-8") as f:
                f.writelines(f"{secretspace_server.utc_now()} {text}\n"
                             for text in notes)
        except OSError:
            pass
    return moved


def _own_folder(path, service) -> None:
    """The folder with rights of its own, made when missing."""
    if windows_security.is_link(path) and not _trusted_owner(path):
        _remove_any(path)
    os.makedirs(path, exist_ok=True)
    if not windows_security.is_link(path):      # an administrator's link
        windows_security.apply(path, service)


def windows_folders(config_dir):
    """The store, log and backup folders, writable by LOCAL SERVICE."""
    for sub in ("store", "logs", "backups"):
        _own_folder(os.path.join(config_dir, sub), MODIFIES)


# ---------------------------------------------------------------------------
# Commands
# ---------------------------------------------------------------------------
def next_steps(host, port, addresses, allow=(), https=False):
    """What to type on the PCs."""
    scheme = "https" if https else "http"
    lines = []
    targets = networks_for(host, addresses)
    if host == LOCALHOST:
        lines.append("Listening on this machine only: no PC can connect.")
        return lines
    if host == ALL_NETWORKS and not targets:
        lines.append(f"PCs: enter {scheme}://<this machine's address>:{port} "
                     f"in Settings -> Sync.")
    for address, network in targets:
        lines.append(f"PCs on {network}: enter {scheme}://{address}:{port} in "
                     f"Settings -> Sync.")
    if allow:
        lines.append(f"Also let in: {', '.join(allow)} -- they use whichever "
                     f"of the addresses above reaches this machine.")
    return lines


def cmd_setup(args, ask=input, say=print, run=_run):
    windows = args.platform == "windows"
    env_path = os.path.join(args.config_dir, "sync.env")
    token_path = os.path.join(args.config_dir, "token")
    # Before anything in the folder is believed. (Not when the admin helper
    # runs this for a change of the settings: the server is running.)
    if windows and not args.defer_restart and \
            windows_config_dir(run, say, args) and args.keep and \
            not os.path.exists(env_path):
        # An upgrade of a server that never was: nobody is there to answer
        # questions, so what a silent first install uses.
        args.host = args.host or ALL_NETWORKS
        args.port = args.port or DEFAULT_PORT
    current = read_settings(env_path)
    addresses = list_addresses(run, args.platform)
    keep = args.keep and "HOST" in current and "PORT" in current

    if args.host or keep:
        host, problem = check_host(args.host or current["HOST"],
                                   addresses)
        if problem:
            sys.exit(problem)
    else:
        host = choose_host(ask, say, addresses,
                           current.get("HOST", ALL_NETWORKS))
    if args.port or keep:
        port, problem = check_port(str(args.port or current["PORT"]))
        if problem:
            sys.exit(problem)
    else:
        port = choose_port(ask, say,
                           current.get("PORT", str(DEFAULT_PORT)))

    # The extra addresses: --allow-from sets them; with the other questions
    # answered by flags they stay as saved; otherwise they are asked too.
    old_allow, _ = check_allow(current.get("ALLOW_FROM"))
    old_allow = old_allow or []
    if args.allow_from is not None:
        allow, problem = check_allow(",".join(args.allow_from))
        if problem:
            sys.exit(problem)
    elif keep or args.host or args.port or host == LOCALHOST:
        allow = old_allow
    else:
        allow = choose_allow(ask, say, old_allow)

    changed = (current.get("HOST"), current.get("PORT")) != (host, str(port))
    if changed and port_in_use(host if host != ALL_NETWORKS else "", port):
        say(f"Note: something is already listening on port {port}. If it is "
            f"not this server, pick another port.")

    os.makedirs(args.config_dir, exist_ok=True)
    tls = tls_of(current)
    write_atomic(env_path, render_env(host, port, allow, tls=tls,
                                      admin=admin_of(current)).encode())
    if not windows:
        os.chmod(env_path, 0o644)
    say(f"Wrote {env_path}: listening on {host}:{port}.")

    if read_token(token_path) is None:
        token = write_token(token_path, args.platform, run)
        say(f"Created the token in {token_path}. It is the sign-up code: an "
            "app asks for it once, to make an account here.")
        if windows:
            say(f"Token (the sign-up code): {token}")
        else:
            say(f"Show it with: sudo cat {token_path}")

    if windows:
        windows_folders(args.config_dir)
        say(firewall_windows(run, host, port, addresses, allow,
                             admin_port_of(current)))
        program, prefix = server_command()
        result = register_task(run, program, task_arguments(
            args.config_dir, host, port, prefix, tls, admin_of(current)))
        if not ok(result):
            sys.exit(f"Could not create the scheduled task: "
                     f"{(result.stderr if result else '').strip()}")
        if args.defer_restart:
            say("Updated the task; the helper restarts the server.")
        else:
            say(install_helper_task(run, args.config_dir))
            say("Started the server; it also starts by itself when Windows "
                "starts." if restart_task(run) else
                f"Created the task, but it did not start. Open Task "
                f"Scheduler, find '{TASK_NAME}' and check its last result.")
    else:
        old_host = current.get("HOST")
        old_port = current.get("PORT")
        old_sources = [*(n for _, n in networks_for(old_host, addresses)),
                       *old_allow] if old_host and old_port else []
        new_sources = [] if host == LOCALHOST else \
            [*(n for _, n in networks_for(host, addresses)), *allow]
        if changed or allow != old_allow:
            firewall_linux(run, say, new_sources, port, old_sources,
                           int(old_port or 0))
        if not old_host:
            # The first setup: the admin page (443 unless set) as well.
            firewall_admin_linux(run, say, {**current, "HOST": host}, {})
        if changed and not args.defer_restart:
            say(restart_service(run))
    if tls and changed:
        covered = certificate_addresses(tls[0])
        missing = [a for a, _ in networks_for(host, addresses)
                   if a not in covered]
        if missing:
            say(f"HTTPS is on, but its certificate does not cover "
                f"{', '.join(missing)}. Run the `tls` command again, then "
                f"copy the new certificate to the devices.")
    for line in next_steps(host, port, addresses, allow, bool(tls)):
        say(line)


#: Said when an admin made a sign-up code, or closed sign-up.
TOKEN_UNUSED = ("Note: this token opens nothing. Sign-up has its own code, or "
                "is closed: see Sign-up on the admin web page.")


def token_unused(args):
    """Whether sign-up no longer goes by the token."""
    return secretspace_server.AccountStore(store_dir(args)).signup() \
        is not None


def cmd_new_token(args, ask=input, say=print, run=_run):
    token_path = os.path.join(args.config_dir, "token")
    if not args.yes:
        say("The token is the sign-up code for new accounts. Accounts and "
            "devices that already sync are not affected.")
        if token_unused(args):
            say(TOKEN_UNUSED)
        if ask("Replace the token? [y/N]: ").strip().lower() not in ("y",
                                                                      "yes"):
            say("Token unchanged.")
            return
    os.makedirs(args.config_dir, exist_ok=True)
    token = write_token(token_path, args.platform, run)
    if args.platform == "windows":
        say("Restarted the server." if restart_task(run) else
            f"Restart '{TASK_NAME}' in Task Scheduler to use the new token.")
    else:
        say(restart_service(run))
    say("")
    say("New token:")
    say(f"    {token}")
    say("")
    say(TOKEN_UNUSED if token_unused(args) else
        "Give it to people who are to make an account here, as the sign-up "
        "code. The old one no longer works.")


def cmd_show_token(args, ask=input, say=print, run=_run):
    token = read_token(os.path.join(args.config_dir, "token"))
    if token is None:
        sys.exit("There is no token yet; run the setup first.")
    say(token)
    if token_unused(args):              # not on stdout, which scripts read
        print(TOKEN_UNUSED, file=sys.stderr)


def cmd_remove(args, ask=input, say=print, run=_run):
    """Windows: delete the task and the firewall rule. Keeps the vaults."""
    if args.platform != "windows":
        sys.exit(f"On Linux: sudo systemctl disable --now {SERVICE}, then "
                 f"delete the files listed in README.md.")
    run(powershell(f"Stop-ScheduledTask -TaskName {ps_quote(TASK_NAME)} "
                   "-ErrorAction SilentlyContinue; "
                   f"Unregister-ScheduledTask -TaskName {ps_quote(TASK_NAME)} "
                   "-Confirm:$false -ErrorAction SilentlyContinue; "
                   f"Stop-ScheduledTask -TaskName {ps_quote(HELPER_TASK_NAME)} "
                   "-ErrorAction SilentlyContinue; "
                   f"Unregister-ScheduledTask -TaskName "
                   f"{ps_quote(HELPER_TASK_NAME)} -Confirm:$false "
                   "-ErrorAction SilentlyContinue; "
                   f"Remove-NetFirewallRule -Group {ps_quote(FIREWALL_GROUP)} "
                   "-ErrorAction SilentlyContinue"))
    say(f"Removed the tasks and the firewall rules. The vaults, the token "
        f"and the settings are still in {args.config_dir}.")


# ---------------------------------------------------------------------------
# An install from before the rename
# ---------------------------------------------------------------------------
def unit_text(user=SERVICE_USER, program_dir=PROGRAM_DIR,
              config_dir=CONFIG_DIR, data_dir=DATA_DIR) -> str:
    """The systemd unit, as server/secretspace-sync.service ships it."""
    return f"""[Unit]
Description=SecretSpace sync server (encrypted vault blob store)
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
# These paths match the install steps in README.md. Change them only if you
# put things somewhere else.
User={user}
Group={user}
WorkingDirectory={program_dir}/server
# Where it listens comes from {config_dir}/sync.env (the HOST and PORT
# settings), which the setup writes: run it again to change them, no edit
# here needed. 0.0.0.0 listens on every network this machine is on; limit
# who can connect with the firewall (README.md, step 4). The file is
# required on purpose: without it the server would quietly fall back to
# 127.0.0.1, which no PC can reach.
EnvironmentFile={config_dir}/sync.env
ExecStart=/usr/bin/python3 {program_dir}/server/{SERVER_FILE} \\
    --store {data_dir}/store \\
    --token-file {config_dir}/token \\
    --settings {config_dir}/sync.env

Restart=on-failure
RestartSec=5

# The admin web page listens on 443 by default (the ADMIN_PORT setting):
# this lets the service account bind a port below 1024, and nothing else.
AmbientCapabilities=CAP_NET_BIND_SERVICE

# Files and connections open at once: more than the server's own limits on
# connections (MAX_CONNECTIONS) can use up.
LimitNOFILE=4096

# The service reads one token and writes one directory; nothing else on the
# filesystem needs to be reachable from it.
NoNewPrivileges=yes
PrivateTmp=yes
ProtectSystem=strict
ProtectHome=yes
ReadWritePaths={data_dir}
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectControlGroups=yes
# AF_UNIX: the admin page asks the privileged helper on its Unix socket.
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX
RestrictNamespaces=yes
LockPersonality=yes
MemoryDenyWriteExecute=yes

[Install]
WantedBy=multi-user.target
"""


#: Everything `migrate` renames on Linux, as (old, new); --undo swaps them.
_NOW = {"service": SERVICE, "user": SERVICE_USER, "program": PROGRAM_DIR,
        "config": CONFIG_DIR, "data": DATA_DIR, "prefix": ENV_PREFIX}
_BEFORE = {"service": LEGACY_SERVICE, "user": LEGACY_SERVICE_USER,
           "program": LEGACY_PROGRAM_DIR, "config": LEGACY_CONFIG_DIR,
           "data": LEGACY_DATA_DIR, "prefix": LEGACY_ENV_PREFIX}


def _user_exists(run, name) -> bool:
    return ok(run(["id", "-u", name]))


def cmd_migrate(args, ask=input, say=print, run=_run):
    """
    Linux: move an install from before the rename to the current names --
    folders, service, its user, the settings' keys. The port, the token and
    the vaults are not changed. Windows: the installer's setup step does the
    same (migrate_windows); here it only says so.
    """
    if args.platform == "windows":
        say("On Windows the installer does this: run the current "
            "SecretSpace-Server-Installer.exe.")
        return
    root = getattr(args, "root", "") or ""

    def at(path):
        return os.path.join(root, path.lstrip("/")) if root else path

    old, new = (_NOW, _BEFORE) if args.undo else (_BEFORE, _NOW)
    folders = [(old[k], new[k]) for k in ("program", "config", "data")]
    present = [(a, b) for a, b in folders if os.path.isdir(at(a))]
    if not present:
        say(f"Nothing to move: there is no {old['config']} here. "
            + ("This server already has the current names."
               if os.path.isdir(at(new["config"])) else
               "This machine has no SecretSpace sync server."))
        return
    in_the_way = [b for _, b in present if os.path.exists(at(b))]
    if in_the_way:
        sys.exit("Both the old and the new folders exist: "
                 + ", ".join(in_the_way) + ". Nothing was changed. Look at "
                 "them, remove the ones that are not in use, and run this "
                 "again.")

    rename_user = _user_exists(run, old["user"]) and \
        not _user_exists(run, new["user"])
    say("Back up first:")
    say("    sudo tar czf ~/secretspace-server-backup.tgz "
        + " ".join(a for a, _ in present))
    say("")
    say("This will:")
    say(f"  - stop and disable the service {old['service']}")
    if rename_user:
        say(f"  - rename the user and group {old['user']} to {new['user']}")
    for a, b in present:
        say(f"  - move {a} to {b}")
    say(f"  - write {new['config']}/sync.env with the "
        f"{new['prefix']}... settings")
    say(f"  - install {new['service']}.service, remove "
        f"{old['service']}.service, and start {new['service']}")
    say("The port, the token and the vaults stay as they are.")
    if args.dry_run:
        say("")
        say("Dry run: nothing was changed.")
        return
    if not args.yes and ask("Go ahead? [y/N]: ").strip().lower() not in (
            "y", "yes"):
        say("Nothing was changed.")
        return

    # Before the README had the `tls` command, HTTPS was turned on by adding
    # --cert and --key to the unit file by hand. The new unit does not have
    # them, so they are carried into sync.env instead of being lost.
    old_unit_tls = unit_tls(os.path.join(at(UNIT_DIR), old["service"] + ".service"))
    systemd = bool(shutil.which("systemctl"))
    if systemd:
        run(["systemctl", "stop", old["service"]])
        run(["systemctl", "disable", old["service"]])
    if rename_user:
        for cmd in (["usermod", "-l", new["user"], old["user"]],
                    ["groupmod", "-n", new["user"], old["user"]]):
            result = run(cmd)
            if not ok(result):
                sys.exit(f"Could not run {' '.join(cmd)}: "
                         f"{(result.stderr if result else '').strip()}\n"
                         "Nothing else was changed. Start the old service "
                         f"again with: sudo systemctl enable --now "
                         f"{old['service']}")
        say(f"Renamed the user {old['user']} to {new['user']}.")
    for a, b in present:
        os.makedirs(os.path.dirname(at(b)), exist_ok=True)
        shutil.move(at(a), at(b))
        say(f"Moved {a} to {b}.")

    env_path = os.path.join(at(new["config"]), "sync.env")
    settings = read_settings(env_path)
    if "HOST" in settings and "PORT" in settings:
        allow, _ = check_allow(settings.get("ALLOW_FROM"))
        tls = tls_of(settings) or old_unit_tls
        if tls:
            # The certificate moved with its folder.
            tls = tuple(path.replace(old["config"], new["config"], 1)
                        for path in tls)
        write_atomic(env_path, render_env(settings["HOST"], settings["PORT"],
                                          allow or [], new["prefix"],
                                          tls, admin_of(settings)).encode())
        os.chmod(env_path, 0o644)
        say(f"Wrote {new['config']}/sync.env.")
        if old_unit_tls and not tls_of(settings):
            say("Your old unit served HTTPS (--cert/--key); that is now in "
                "sync.env, so it stays on.")

    # The program files of the old name, once the current ones are beside them.
    server_dir = os.path.join(at(new["program"]), "server")
    if not args.undo and os.path.isfile(os.path.join(server_dir, SERVER_FILE)):
        for name in LEGACY_PROGRAM_FILES:
            try:
                os.remove(os.path.join(server_dir, name))
            except OSError:
                pass

    unit_dir = at(UNIT_DIR)
    os.makedirs(unit_dir, exist_ok=True)
    write_atomic(os.path.join(unit_dir, new["service"] + ".service"),
                 unit_text(new["user"], new["program"], new["config"],
                           new["data"]).encode())
    try:
        os.remove(os.path.join(unit_dir, old["service"] + ".service"))
    except OSError:
        pass
    if systemd:
        run(["systemctl", "daemon-reload"])
        result = run(["systemctl", "enable", "--now", new["service"]])
        say(f"Started {new['service']}." if ok(result) else
            f"Could not start {new['service']}: "
            f"{(result.stderr if result else '').strip()}\n"
            f"Look at: journalctl -u {new['service']} -n 50")
    else:
        say("No systemd here; start the server yourself.")
    if "PORT" in settings:
        say(f"Check it: curl http://127.0.0.1:{settings['PORT']}/health")
    say("The other way round: sudo python3 "
        f"{new['program']}/server/secretspace_setup.py migrate"
        + ("" if args.undo else " --undo"))


def migrate_windows(run, say, old_dir, new_dir) -> bool:
    """
    Windows: an install from before the rename. Its task and firewall rules
    go (the setup that follows makes the current ones), its data folder
    moves to the current name. True when there was one. Port, token and
    vaults are not changed.
    """
    if not os.path.isdir(old_dir):
        return False
    run(powershell(
        f"Stop-ScheduledTask -TaskName {ps_quote(LEGACY_TASK_NAME)} "
        "-ErrorAction SilentlyContinue; "
        f"Unregister-ScheduledTask -TaskName {ps_quote(LEGACY_TASK_NAME)} "
        "-Confirm:$false -ErrorAction SilentlyContinue; "
        f"Remove-NetFirewallRule -Group {ps_quote(LEGACY_FIREWALL_GROUP)} "
        "-ErrorAction SilentlyContinue"))
    if os.path.exists(new_dir):
        say(f"Both {old_dir} and {new_dir} exist; using {new_dir} and "
            f"leaving the other alone.")
        return True
    try:
        shutil.move(old_dir, new_dir)
    except OSError as e:
        sys.exit(f"Could not move {old_dir} to {new_dir}: {e}. Close "
                 "anything that has it open and run the installer again.")
    # Its settings file still has the old keys; the setup that called this
    # reads them and writes the file again with the current ones.
    say(f"Moved the server's data from {old_dir} to {new_dir}.")
    return True


# ---------------------------------------------------------------------------
# HTTPS
# ---------------------------------------------------------------------------
CERT_FILE = "server.crt"
KEY_FILE = "server.key"
#: How long a certificate made here is valid. A self-signed certificate that
#: the devices pin is not checked against any authority, so a short life buys
#: nothing but a day when every device stops syncing.
CERT_DAYS = 3650


def unit_tls(path):
    """(certificate, key) from the --cert/--key of a unit file, or None."""
    try:
        with open(path, encoding="utf-8") as f:
            words = f.read().replace("\\\n", " ").split()
    except OSError:
        return None
    found = {}
    for flag in ("--cert", "--key"):
        if flag in words and words.index(flag) + 1 < len(words):
            found[flag] = words[words.index(flag) + 1]
    if "--cert" in found and "--key" in found:
        return found["--cert"], found["--key"]
    return None


def certificate_addresses(cert_path):
    """The IP addresses a certificate is made for (its subjectAltName)."""
    try:
        import ssl
        decoded = ssl._ssl._test_decode_cert(cert_path)
    except Exception:
        return []
    return [value for kind, value in decoded.get("subjectAltName", ())
            if kind == "IP Address"]


def certificate_fingerprint(cert_path):
    """SHA-256 of the certificate, as the colon-separated hex browsers show."""
    import hashlib
    import ssl
    with open(cert_path, encoding="ascii") as f:
        der = ssl.PEM_cert_to_DER_cert(f.read())
    digest = hashlib.sha256(der).hexdigest().upper()
    return ":".join(digest[i:i + 2] for i in range(0, len(digest), 2))


def tls_addresses(host, addresses):
    """What the certificate must name: every address the devices may use."""
    found = [a for a, _ in networks_for(host, addresses)]
    if host not in (ALL_NETWORKS, LOCALHOST) and host not in found:
        found.append(host)
    found.append(LOCALHOST)
    return list(dict.fromkeys(found))


def make_certificate(run, cert_path, key_path, ips, names):
    """
    A self-signed certificate and its key, with openssl: an EC P-256 key, the
    addresses and names it serves in subjectAltName (what a TLS client checks;
    the CN is ignored). Returns None, or a message saying what went wrong.
    """
    openssl = shutil.which("openssl")
    if not openssl:
        return ("openssl is not installed. On Ubuntu: sudo apt install "
                "openssl. On Windows it comes with Git for Windows "
                "(C:\\Program Files\\Git\\usr\\bin), or turn HTTPS on by hand "
                "as README.md describes.")
    san = ",".join([f"IP:{ip}" for ip in ips] + [f"DNS:{n}" for n in names])
    result = run([openssl, "req", "-x509", "-newkey", "ec",
                  "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes",
                  "-sha256", "-days", str(CERT_DAYS),
                  "-keyout", key_path, "-out", cert_path,
                  "-subj", "/CN=SecretSpace sync server",
                  "-addext", f"subjectAltName={san}",
                  "-addext", "basicConstraints=critical,CA:TRUE,pathlen:0",
                  "-addext", "keyUsage=critical,digitalSignature,keyCertSign",
                  "-addext", "extendedKeyUsage=serverAuth"])
    if not ok(result):
        return ("openssl could not make the certificate: "
                f"{(result.stderr if result else '').strip()}")
    return None


def protect_key(run, path, platform):
    """The private key: the service account and administrators only."""
    if platform == "windows":
        run(["icacls", path, "/inheritance:r", "/grant:r",
             f"{SID_SYSTEM}:F", f"{SID_ADMINS}:F", f"{SID_LOCAL_SERVICE}:R"])
    else:
        os.chmod(path, 0o600)
        _own_file(path)


def restart_server(run, platform, config_dir, settings, restart=True):
    """Restart with the settings now in sync.env. Returns what happened.
    ``restart`` False (the admin helper restarts it afterwards): on Windows
    only the task gets the new settings."""
    if platform != "windows":
        return restart_service(run) if restart else \
            "The helper restarts the server."
    program, prefix = server_command()
    result = register_task(run, program, task_arguments(
        config_dir, settings["HOST"], settings["PORT"], prefix,
        tls_of(settings), admin_of(settings)))
    if not ok(result):
        return ("Could not update the scheduled task: "
                f"{(result.stderr if result else '').strip()}")
    if not restart:
        return "Updated the task; the helper restarts the server."
    return ("Restarted the server." if restart_task(run) else
            f"Restart '{TASK_NAME}' in Task Scheduler to use it.")


def cmd_tls(args, ask=input, say=print, run=_run):
    """
    HTTPS on (`tls`), off (`tls off`), or what is in use (`tls show`).
    Turning it on makes a new certificate every time: the devices then need
    the new certificate file.
    """
    env_path = os.path.join(args.config_dir, "sync.env")
    settings = read_settings(env_path)
    if "HOST" not in settings or "PORT" not in settings:
        sys.exit("Run the setup first: there is no sync.env yet.")
    host, port = settings["HOST"], settings["PORT"]
    allow, _ = check_allow(settings.get("ALLOW_FROM"))
    current = tls_of(settings)
    action = args.action or "on"

    if action == "show":
        if not current:
            say(f"HTTPS is off: the server answers on http://...:{port}.")
            return
        say(f"HTTPS is on, with {current[0]}.")
        covered = certificate_addresses(current[0])
        if covered:
            say(f"  It is made for: {', '.join(covered)}")
        try:
            say(f"  SHA-256: {certificate_fingerprint(current[0])}")
        except (OSError, ValueError) as e:
            say(f"  It cannot be read: {e}")
        return

    if action == "off":
        if not current:
            say("HTTPS is already off.")
            return
        if not args.yes and ask(
                "Turn HTTPS off? Every device then needs http:// again. "
                "[y/N]: ").strip().lower() not in ("y", "yes"):
            say("Nothing changed.")
            return
        write_atomic(env_path, render_env(host, port, allow or [],
                                          admin=admin_of(settings)).encode())
        if args.platform != "windows":
            os.chmod(env_path, 0o644)
        say(f"HTTPS is off; the certificate files stay in {args.config_dir}.")
        fresh = read_settings(env_path)
        say(restart_server(run, args.platform, args.config_dir, fresh,
                           not args.defer_restart))
        say(f"On each device: Settings -> Sync, change the address to "
            f"http://...:{port} and clear the certificate file.")
        return

    if host == LOCALHOST:
        sys.exit("The server listens on this machine only; HTTPS would protect "
                 "nothing. Run the setup to choose a network first.")
    addresses = list_addresses(run, args.platform)
    ips = tls_addresses(host, addresses)
    names = list(dict.fromkeys(
        n for n in (socket.gethostname(), "localhost") if n))
    extra = getattr(args, "add_name", None)
    if extra:
        try:
            extra = secretspace_server.check_helper_request("tls-new",
                                                            [extra])[0]
        except ValueError as e:
            sys.exit(str(e))
        try:
            ipaddress.ip_address(extra)
            ips = list(dict.fromkeys([*ips, extra]))
        except ValueError:
            names = list(dict.fromkeys([*names, extra]))
    if current and not args.yes:
        say("HTTPS is on already. A new certificate replaces the old one: "
            "every device then needs the new certificate file.")
        if ask("Make a new certificate? [y/N]: ").strip().lower() not in (
                "y", "yes"):
            say("Nothing changed.")
            return
    os.makedirs(args.config_dir, exist_ok=True)
    cert = os.path.join(args.config_dir, CERT_FILE)
    key = os.path.join(args.config_dir, KEY_FILE)
    # Made in a new folder beside the old pair and swapped in only once both
    # exist, so a failure leaves the server's working certificate alone, and
    # the key is never written into a file that was there before.
    work = os.path.join(args.config_dir, ".tls-" + secrets.token_hex(16))
    # (On Windows no mode: 0o700 would there give rights that the moved files
    # keep. The folder inherits the protected ones.)
    os.mkdir(work, *([0o700] if args.platform != "windows" else []))
    new_cert, new_key = (os.path.join(work, n) for n in (CERT_FILE, KEY_FILE))
    try:
        problem = make_certificate(run, new_cert, new_key, ips, names)
        if problem:
            sys.exit(problem)
        protect_key(run, new_key, args.platform)
        if args.platform != "windows":
            os.chmod(new_cert, 0o644)
        os.replace(new_key, key)
        os.replace(new_cert, cert)
    finally:
        shutil.rmtree(work, ignore_errors=True)
    write_atomic(env_path, render_env(host, port, allow or [], tls=(cert, key),
                                      admin=admin_of(settings)).encode())
    if args.platform != "windows":
        os.chmod(env_path, 0o644)
    say(f"Made a certificate for {', '.join(ips)} "
        f"(and {', '.join(names)}), valid {CERT_DAYS // 365} years.")
    say(f"  {cert}")
    say(f"  SHA-256: {certificate_fingerprint(cert)}")
    say(restart_server(run, args.platform, args.config_dir,
                       read_settings(env_path), not args.defer_restart))
    say("")
    say("On each device:")
    say(f"  1. Copy {cert} to it (it is not secret; the key stays here).")
    for address, network in networks_for(host, addresses) or [("<address>", "")]:
        say(f"  2. Settings -> Sync: address https://{address}:{port}, "
            f"certificate file = the copied {CERT_FILE}.")
        break
    say("  The app checks the server against that file, so a machine that "
        "pretends to be the server is refused.")


# ---------------------------------------------------------------------------
# The admin web page (DESIGN-ADMIN-WEB.md)
# ---------------------------------------------------------------------------
def store_dir(args):
    """The vault store the server uses: --store, else where the setup's
    service or task points it."""
    if getattr(args, "store", None):
        return args.store
    if args.platform == "windows":
        return os.path.join(args.config_dir, "store")
    return DATA_DIR + "/store"          # as in the systemd unit


def admin_users(args):
    store = store_dir(args)
    v2 = os.path.join(store, secretspace_server.V2_DIR)
    if args.platform != "windows":
        # The service may write in the store: a link it put there would make
        # root write somewhere else. One that root made (the store on another
        # disk) is fine.
        for path in (store, v2):
            if os.path.islink(path) and os.lstat(path).st_uid != 0:
                sys.exit(f"{path} is a link that root did not make. Nothing "
                         "changed: look at where it leads.")
    return secretspace_server.AdminUsers(v2)


def _hand_to_service(path, platform, say):
    """Linux: the server (its own user) reads and writes the admins' file,
    and must be able to create files in _v2 beside it."""
    if platform == "windows":
        return
    if not _own_file(path):
        say(f"Note: there is no user {SERVICE_USER} here; make sure the "
            f"server can read and write {path}.")


def _new_password(args, ask, say):
    """The new password: from stdin (--password-stdin), else asked twice."""
    if args.password_stdin:
        password = sys.stdin.readline().rstrip("\r\n")
        problem = secretspace_server.admin_password_problem(password)
        if problem:
            sys.exit(problem + " Nothing changed.")
        return password
    secret = getpass.getpass if ask is input else ask
    for _ in range(3):
        password = secret("New password: ")
        problem = secretspace_server.admin_password_problem(
            password, secret("The same again: "))
        if not problem:
            return password
        say(problem)
    sys.exit("Nothing changed.")


def admin_password(args, name, ask, say):
    users = admin_users(args)
    if not isinstance(name, str) or not secretspace_server.VALID_ADMIN.fullmatch(name):
        sys.exit("An admin name is 1 to 32 letters, digits, dots, dashes or "
                 "underscores, starting with a letter or digit.")
    password = _new_password(args, ask, say)
    v2 = os.path.dirname(users.path)
    made_v2 = not os.path.isdir(v2)
    try:
        added = users.set_password(name, password)
    except ValueError as e:
        sys.exit(f"{e} Nothing changed.")
    if made_v2:
        _hand_to_service(v2, args.platform, lambda line: None)
    _hand_to_service(users.path, args.platform, say)
    say(f"{'Added the web admin' if added else 'Changed the password of'} "
        f"{name}. Logins in progress keep going until they end; the server "
        "reads the file on every login, so nothing is restarted.")
    settings = read_settings(os.path.join(args.config_dir, "sync.env"))
    port = admin_port_of(settings)
    if port:
        shown = "" if port == 443 else f":{port}"
        say(f"Open https://<this server>{shown}/admin in a browser on the "
            "local network and log in as " + name + ".")
    else:
        say("The admin page is off: turn it on with `admin port 443`.")


def admin_remove(args, name, say):
    users = admin_users(args)
    if not users.remove(name):
        same = [n for n in users.names() if n.lower() == (name or "").lower()]
        say(f"{name} is not a web admin; nothing changed."
            + (f" {same[0]} is (names are case-sensitive)." if same else ""))
        return
    _hand_to_service(users.path, args.platform, say)
    say(f"{name} is no longer a web admin; their logins end at their next "
        "click.")
    if not users.names():
        say("There are no web admins now: nobody can log in to the admin "
            "page until `admin password NAME` sets one.")


def admin_list(args, say):
    users = admin_users(args)
    names = users.names()
    if not names:
        say("No web admins: set one with `admin password NAME`.")
    else:
        say("Web admins:")
        for name in names:
            say(f"  {name}")
    old = os.path.join(store_dir(args), secretspace_server.V2_DIR, "admins.json")
    if os.path.exists(old):
        say(f"({old} is from the app's admin window before 5.1.0 and is no "
            "longer used; you may delete it.)")


def _write_admin_setting(args, say, run, key, value):
    """ADMIN_PORT or ADMIN_NETWORKS into sync.env, then what follows: the
    firewall rule and the task on Windows, a restart."""
    env_path = os.path.join(args.config_dir, "sync.env")
    settings = read_settings(env_path)
    if "HOST" not in settings or "PORT" not in settings:
        sys.exit("Run the setup first: there is no sync.env yet.")
    if key == "ADMIN_PORT" and value != "0" and value == settings["PORT"]:
        sys.exit(f"Port {value} is the sync port; choose another.")
    admin = admin_of(settings)
    if value:
        admin[key] = value
    else:
        admin.pop(key, None)
    allow, _ = check_allow(settings.get("ALLOW_FROM"))
    write_atomic(env_path, render_env(settings["HOST"], settings["PORT"],
                                      allow or [], tls=tls_of(settings),
                                      admin=admin).encode())
    if args.platform != "windows":
        os.chmod(env_path, 0o644)
    fresh = read_settings(env_path)
    if args.platform == "windows":
        say(firewall_windows(run, fresh["HOST"], fresh["PORT"],
                             list_addresses(run, "windows"), allow or [],
                             admin_port_of(fresh)))
    else:
        firewall_admin_linux(run, say, fresh, settings)
    say(restart_server(run, args.platform, args.config_dir, fresh,
                       not args.defer_restart))
    return fresh


def admin_port(args, value, say, run):
    port, problem = (None, None)
    try:
        port = int(value)
    except (TypeError, ValueError):
        problem = f"{value!r} is not a number."
    if problem is None and not 0 <= port <= 65535:
        problem = "Use a port from 1 to 65535, or 0 to turn the page off."
    if problem:
        sys.exit(problem)
    _write_admin_setting(args, say, run, "ADMIN_PORT", str(port))
    say("The admin page is off." if not port else
        f"The admin page is on port {port}.")


def admin_networks(args, value, say, run):
    text = (value or "").strip()
    try:
        networks = secretspace_server.parse_admin_networks(text)
    except ValueError as e:
        sys.exit(str(e))
    keep = "" if text.lower() in ("", "default") else \
        ",".join(str(n) for n in networks)
    _write_admin_setting(args, say, run, "ADMIN_NETWORKS", keep)
    say("The admin page answers on: " +
        ", ".join(str(n) for n in networks) + ".")


def cmd_admin(args, ask=input, say=print, run=_run):
    """
    The admin web page: its admins (password, remove, list), its port and
    who may open it. From the menu (no action given) it shows the admins
    and asks.
    """
    action, name = getattr(args, "admin_action", None), \
        getattr(args, "name", None)
    if action is None:
        admin_list(args, say)
        answer = ask("Type password NAME, remove NAME, port N or networks "
                     "CIDRS, or Enter to go back: ").strip().split(None, 1)
        if len(answer) != 2 or answer[0].lower() not in (
                "password", "remove", "port", "networks"):
            if answer:
                say("Nothing changed: type password NAME, remove NAME, "
                    "port N or networks CIDRS.")
            return
        action, name = answer[0].lower(), answer[1].strip()
    if action == "list":
        admin_list(args, say)
    elif action == "password":
        admin_password(args, name, ask, say)
    elif action == "remove":
        admin_remove(args, name, say)
    elif action == "port":
        admin_port(args, name, say, run)
    else:
        admin_networks(args, name, say, run)


# ---------------------------------------------------------------------------
# What the logs keep
# ---------------------------------------------------------------------------
def say_log(mode, days, say):
    say({"full": "Addresses in the logs: in full.",
         "short": "Addresses in the logs: shortened to the network "
                  "(192.168.1.0).",
         "off": "Addresses in the logs: not written."}[mode])
    say(f"Lines of the audit logs: kept {days} days." if days else
        "Lines of the audit logs: no limit of days, only the size of the "
        "files.")


def cmd_log(args, ask=input, say=print, run=_run):
    """What the logs keep: shown, or changed with --addresses and --days.
    From the menu it shows them and asks."""
    env_path = os.path.join(args.config_dir, "sync.env")
    settings = read_settings(env_path)
    if "HOST" not in settings or "PORT" not in settings:
        sys.exit("Run the setup first: there is no sync.env yet.")
    addresses, days = args.addresses, args.days
    # A value in the file that is not one counts as the server takes it.
    old = secretspace_server.resolve_log(argparse.Namespace(
        log_addresses=settings.get("LOG_ADDRESSES", ""),
        log_days=settings.get("LOG_DAYS", "")), {})
    if addresses is None and days is None:
        say_log(*old, say)
        if args.command != "menu":
            return
        addresses = ask(f"Addresses: full, short or off [{old[0]}]: ").strip() \
            or old[0]
        days = ask("Days to keep the lines of the audit logs, 0 = no limit "
                   f"[{old[1]}]: ").strip() or str(old[1])
    try:
        mode = old[0] if addresses is None else \
            secretspace_server.check_log_addresses(addresses)
        kept = old[1] if days is None else \
            secretspace_server.check_log_days(days)
    except ValueError as e:
        sys.exit(f"{e} Nothing changed.")
    keep = {**admin_of(settings), "LOG_ADDRESSES": mode, "LOG_DAYS": str(kept)}
    # The defaults are not written: sync.env then stays as it was before.
    if mode == "full":
        del keep["LOG_ADDRESSES"]
    if not kept:
        del keep["LOG_DAYS"]
    if keep == admin_of(settings):
        say_log(mode, kept, say)
        say("Nothing changed.")
        return
    allow, _ = check_allow(settings.get("ALLOW_FROM"))
    write_atomic(env_path, render_env(settings["HOST"], settings["PORT"],
                                      allow or [], tls=tls_of(settings),
                                      admin=keep).encode())
    if args.platform != "windows":
        os.chmod(env_path, 0o644)
    say_log(mode, kept, say)
    if mode != old[0]:
        say("That is for lines written from now on: older lines are not "
            "rewritten.")
    if kept:
        say("Older lines are removed when the server starts, and then once "
            "a day.")
    say(restart_server(run, args.platform, args.config_dir,
                       read_settings(env_path), not args.defer_restart))


# ---------------------------------------------------------------------------
# The addresses of a reverse proxy
# ---------------------------------------------------------------------------
def cmd_public_urls(args, ask=input, say=print, run=_run):
    """Where the apps reach a server behind a reverse proxy: shown, or set.
    From the menu it shows them and asks."""
    env_path = os.path.join(args.config_dir, "sync.env")
    settings = read_settings(env_path)
    if "HOST" not in settings or "PORT" not in settings:
        sys.exit("Run the setup first: there is no sync.env yet.")
    old, given = settings.get("PUBLIC_URLS", ""), args.urls
    if given is None:
        say(f"Public addresses: {old}." if old else
            "Public addresses: none. That is right unless there is a reverse "
            "proxy in front of the server.")
        if args.command != "menu":
            return
        given = ask("Addresses the apps use, e.g. https://pass.example.com, "
                    "'none' to clear them, or Enter to go back: ").strip()
        if not given:
            return
    try:
        urls = [] if given.strip().lower() in NONE_WORDS else \
            secretspace_server.check_public_urls(given)
    except ValueError as e:
        sys.exit(f"{e} Nothing changed.")
    keep = {k: v for k, v in admin_of(settings).items() if k not in URL_KEYS}
    if urls:
        keep["PUBLIC_URLS"] = ",".join(urls)
    if keep == admin_of(settings):
        say("Nothing changed.")
        return
    allow, _ = check_allow(settings.get("ALLOW_FROM"))
    write_atomic(env_path, render_env(settings["HOST"], settings["PORT"],
                                      allow or [], tls=tls_of(settings),
                                      admin=keep).encode())
    if args.platform != "windows":
        os.chmod(env_path, 0o644)
    say(f"Public addresses: {', '.join(urls) or 'none'}.")
    if any(u.startswith("http:") for u in urls):
        say("Note: http:// is not encrypted. Use HTTPS on the proxy where "
            "you can.")
    say(restart_server(run, args.platform, args.config_dir,
                       read_settings(env_path), not args.defer_restart))


# ---------------------------------------------------------------------------
# The admin page's privileged helper
# ---------------------------------------------------------------------------
HELPER_SERVICE = "secretspace-admin-helper"
HELPER_TASK_NAME = "SecretSpace Admin Helper"
#: Windows: an update's installer goes into a new folder with this name and a
#: random part (update_folder). Before 5.4.0 it was always UPDATE_DIR.
UPDATE_PREFIX = "update-"
UPDATE_DIR = "admin-update"
INSTALLER = "SecretSpace-Server-Installer.exe"
SUMS = "SHA256SUMS.txt"
#: The largest installer the helper downloads.
INSTALLER_MAX = 200 * 1024 * 1024
#: The fields a request may have.
HELPER_FIELDS = {"action", "args", "admin", "address"}


def _no_questions(prompt):
    raise SystemExit("The helper cannot answer questions; run the setup on "
                     "the server instead.")


def restart_for_helper(run, platform):
    """Restart the server, after the helper has answered the page."""
    if platform == "windows":
        run(["schtasks", "/End", "/TN", TASK_NAME])
        run(["schtasks", "/Run", "/TN", TASK_NAME])
    else:
        run(["systemctl", "restart", SERVICE])


def _fetch(url, limit=1_000_000):
    request = urllib.request.Request(url, headers={
        "User-Agent": "SecretSpace-Server", "Accept": "*/*"})
    with urllib.request.urlopen(request, timeout=60) as answer:
        data = answer.read(limit + 1)
    if len(data) > limit:
        raise ValueError(f"{url} is larger than expected.")
    return data


def _launch_detached(argv):
    """Windows: start the installer so that it outlives the helper (it ends
    the helper's task before it replaces the program)."""
    flags = (getattr(subprocess, "DETACHED_PROCESS", 0x8) |
             getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0x200) |
             getattr(subprocess, "CREATE_BREAKAWAY_FROM_JOB", 0x1000000))
    subprocess.Popen(argv, creationflags=flags, close_fds=True,
                     stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                     stderr=subprocess.DEVNULL)


def update_linux(run):
    """apt: refresh the lists, then upgrade the package in a unit of its
    own (systemd-run), which outlives this helper when the package restarts
    it."""
    result = run(["apt-get", "update", "-q"])
    if not ok(result):
        return False, ("apt-get update failed: "
                       f"{(result.stderr if result else '').strip()[-500:]}")
    result = run(["systemd-run", "--unit", "secretspace-server-update",
                  "--collect", "--setenv=DEBIAN_FRONTEND=noninteractive",
                  "/usr/bin/apt-get", "install", "--only-upgrade", "-y", "-q",
                  "secretspace-server"])
    if not ok(result):
        return False, ("Could not start the update: "
                       f"{(result.stderr if result else '').strip()[-500:]}")
    return True, ("The update runs now (secretspace-server-update). If there "
                  "is a newer version, the server restarts with it; reload "
                  "this page in a minute.")


def update_folder(config_dir):
    """
    A new folder that only SYSTEM and administrators may open, for one
    update: it did not exist before, so nobody can have prepared it. Those
    of earlier updates go.
    """
    for name in os.listdir(config_dir):
        if name == UPDATE_DIR or name.startswith(UPDATE_PREFIX):
            try:
                _remove_any(os.path.join(config_dir, name))
            except OSError:
                pass                    # an installer still running
    folder = os.path.join(config_dir, UPDATE_PREFIX + secrets.token_hex(16))
    os.mkdir(folder)
    windows_security.apply(folder, None)
    if os.listdir(folder):              # put there before the rights were set
        raise OSError(f"{folder} is not empty")
    return folder


def update_windows(run, config_dir, fetch=_fetch, launch=_launch_detached,
                   current=None):
    """
    The newest release of SecretSpace-Server-Windows: its installer, checked
    against the SHA-256 in the release's SHA256SUMS.txt, downloaded into a
    folder only SYSTEM and administrators may open, and run silently.
    """
    repo = secretspace_server.RELEASE_REPOS["windows"]
    current = secretspace_server.SERVER_VERSION if current is None else current
    try:
        release = json.loads(fetch(f"https://api.github.com/repos/{repo}"
                                   "/releases/latest").decode("utf-8"))
        tag = str(release.get("tag_name", ""))
        version = tag[1:] if tag.startswith("v") else tag
        if not re.fullmatch(r"\d{1,4}\.\d{1,4}\.\d{1,4}", version):
            return False, f"The newest release has no version number: {tag!r}."
        if secretspace_server.version_tuple(version) <= \
                secretspace_server.version_tuple(current):
            return True, f"Up to date: {current or '?'} (newest {version})."
        assets = {a.get("name"): a.get("browser_download_url", "")
                  for a in release.get("assets", []) if isinstance(a, dict)}
        prefix = f"https://github.com/{repo}/releases/download/"
        if not all(str(assets.get(n, "")).startswith(prefix)
                   for n in (INSTALLER, SUMS)):
            return False, (f"The release {version} has no {INSTALLER} and "
                           f"{SUMS}: nothing was installed.")
        sums = fetch(assets[SUMS]).decode("utf-8", "replace")
        expected = ""
        for line in sums.splitlines():
            parts = line.split()
            if len(parts) == 2 and parts[1].lstrip("*") == INSTALLER and \
                    re.fullmatch(r"[0-9a-fA-F]{64}", parts[0]):
                expected = parts[0].lower()
        if not expected:
            return False, f"{SUMS} names no {INSTALLER}: nothing was installed."
        data = fetch(assets[INSTALLER], INSTALLER_MAX)
    except (OSError, ValueError) as e:
        return False, f"The release could not be downloaded: {e}"
    if hashlib.sha256(data).hexdigest() != expected:
        return False, (f"The downloaded {INSTALLER} does not match its "
                       f"SHA-256 in {SUMS}: nothing was installed.")
    try:
        folder = update_folder(config_dir)
        path = os.path.join(folder,
                            f"SecretSpace-Server-Installer-{version}.exe")
        write_atomic(path, data)
    except OSError as e:
        return False, ("There is no safe place for the installer: "
                       f"{e}. Nothing was installed.")
    launch([path, "/VERYSILENT", "/SUPPRESSMSGBOXES", "/NORESTART"])
    return True, (f"Installing SecretSpace Server {version} now; the server "
                  "restarts by itself. Reload this page in a minute.")


def helper_dispatch(request, config_dir, platform, run=_run, setup=None,
                    update=None):
    """
    One request of the admin page: checked against the allow-list
    (secretspace_server.check_helper_request), then carried out with the
    commands of this file -- never through a shell. Returns (reply, then):
    ``then`` is the restart to run once the reply has gone, or None.
    """
    if not isinstance(request, dict) or set(request) - HELPER_FIELDS:
        return {"ok": False, "message": "That is not a request the helper "
                                        "takes."}, None
    action = request.get("action")
    try:
        args = secretspace_server.check_helper_request(
            action, request.get("args", []))
    except ValueError as e:
        return {"ok": False, "message": str(e)}, None
    said = []

    def setup_command(argv):
        try:
            (setup or main)(["--config-dir", config_dir, "--platform",
                             platform, "--defer-restart", *argv],
                            ask=_no_questions, say=said.append, run=run)
            return True
        except SystemExit as stop:
            if stop.code not in (None, 0):
                said.append(str(stop.code))
                return False
            return True

    def answer(done, then=None):
        return ({"ok": bool(done), "message": "\n".join(said).strip()},
                then if done else None)

    def restart():
        restart_for_helper(run, platform)

    if action == "set-port":
        kind, port = args
        if kind == "sync":
            return answer(setup_command(["setup", "--keep", "--port", port]),
                          restart)
        return answer(setup_command(["admin", "port", port]), restart)
    if action == "set-admin-networks":
        return answer(setup_command(["admin", "networks", args[0]]), restart)
    if action == "set-log":
        return answer(setup_command(["log", "--addresses", args[0],
                                     "--days", args[1]]), restart)
    if action in ("firewall-allow", "firewall-remove"):
        settings = read_settings(os.path.join(config_dir, "sync.env"))
        if "HOST" not in settings or "PORT" not in settings:
            return {"ok": False, "message": "The server is not set up yet."}, None
        current, _ = check_allow(settings.get("ALLOW_FROM"))
        current = current or []
        if action == "firewall-allow":
            if args[0] in current:
                return {"ok": True, "message": f"{args[0]} is let in "
                                               "already."}, None
            new = [*current, args[0]]
        else:
            if args[0] not in current:
                return {"ok": False, "message": f"{args[0]} is not on the "
                                                "list."}, None
            new = [a for a in current if a != args[0]]
        return answer(setup_command(["setup", "--keep", "--allow-from",
                                     ",".join(new) or "none"]))
    if action == "tls-new":
        extra = ["--add-name", args[0]] if args else []
        return answer(setup_command(["tls", "on", "--yes", *extra]), restart)
    if action == "restart":
        return {"ok": True, "message": "Restarting the server: this page is "
                                       "back in a few seconds."}, restart
    # update
    if update is not None:
        done, message = update()
    elif platform == "windows":
        done, message = update_windows(run, config_dir)
    else:
        done, message = update_linux(run)
    return {"ok": done, "message": message}, None


def _log_helper(request, reply):
    """One line per request, to the journal (Linux) or the task's log."""
    who = request.get("admin", "?") if isinstance(request, dict) else "?"
    # As the server sends it: shortened or empty when its logs are to be so.
    where = (request.get("address", "?") or "-") \
        if isinstance(request, dict) else "?"
    what = request.get("action", "?") if isinstance(request, dict) else "?"
    print(f"{secretspace_server.utc_now()} {what} "
          f"{json.dumps(request.get('args', []) if isinstance(request, dict) else [])} "
          f"by {who} from {where}: {'done' if reply.get('ok') else 'refused'}")
    sys.stdout.flush()


def _read_request(data):
    try:
        return json.loads(data.decode("utf-8"))
    except (ValueError, UnicodeDecodeError):
        return None


# -- Linux: a Unix socket ---------------------------------------------------
def peer_uid(conn):
    """The user id of the process at the other end of a Unix socket."""
    creds = conn.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED,
                            struct.calcsize("3i"))
    return struct.unpack("3i", creds)[1]


def helper_connection(conn, allowed_uids, config_dir, run=_run,
                      dispatch=helper_dispatch, uid_of=peer_uid):
    """Answer one connection on the helper's socket. Returns what to run
    after the answer has gone (a restart), or None."""
    conn.settimeout(15)
    try:
        uid = uid_of(conn)
    except OSError:
        uid = None
    if uid not in allowed_uids:
        reply, then = {"ok": False, "message": "Not allowed."}, None
        request = {}
    else:
        data = b""
        try:
            while b"\n" not in data and len(data) <= \
                    secretspace_server.HELPER_MESSAGE_MAX:
                chunk = conn.recv(65536)
                if not chunk:
                    break
                data += chunk
        except OSError:
            data = b""
        request = _read_request(data.split(b"\n", 1)[0]) \
            if len(data) <= secretspace_server.HELPER_MESSAGE_MAX else None
        if request is None:
            reply, then = {"ok": False, "message": "The request cannot be "
                                                   "read."}, None
        else:
            reply, then = dispatch(request, config_dir, "linux", run)
    _log_helper(request if isinstance(request, dict) else {}, reply)
    try:
        conn.sendall(json.dumps(reply).encode("utf-8") + b"\n")
    except OSError:
        pass
    return then


def serve_helper_socket(path, config_dir, run=_run):
    """Linux, as root: listen on ``path`` (root:secretspace, 0660) and take
    one request at a time, from root or the service account only."""
    import grp
    import pwd
    allowed = {0}
    gid = None
    try:
        allowed.add(pwd.getpwnam(SERVICE_USER).pw_uid)
        gid = grp.getgrnam(SERVICE_USER).gr_gid
    except KeyError:
        print(f"There is no user {SERVICE_USER}: only root may use the helper.")
    os.makedirs(os.path.dirname(path), exist_ok=True)
    try:
        os.unlink(path)
    except FileNotFoundError:
        pass
    listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    old = os.umask(0o177)
    try:
        listener.bind(path)
    finally:
        os.umask(old)
    if gid is not None:
        os.chown(path, 0, gid)
        os.chmod(path, 0o660)
    listener.listen(4)
    print(f"SecretSpace admin helper on {path}")
    sys.stdout.flush()
    while True:
        conn, _ = listener.accept()
        with conn:
            then = helper_connection(conn, allowed, config_dir, run)
        if then is not None:
            time.sleep(1)               # let the page show the answer first
            then()


# -- Windows: request files ----------------------------------------------------
REQUEST_NAME = re.compile(r"[0-9a-f]{32}\.json")


def helper_folders(run, config_dir):
    """The request folder (the server may write, nobody else but SYSTEM and
    administrators) and the reply folder (the server may read)."""
    requests = os.path.join(config_dir, secretspace_server.HELPER_REQUESTS)
    replies = os.path.join(config_dir, secretspace_server.HELPER_REPLIES)
    for path, service in ((requests, MODIFIES), (replies, READS)):
        _own_folder(path, service)
    return requests, replies


def process_helper_requests(config_dir, run=_run, dispatch=helper_dispatch,
                            clock=time.time, sleep=time.sleep):
    """Windows: answer every request file waiting now. Returns how many."""
    requests = os.path.join(config_dir, secretspace_server.HELPER_REQUESTS)
    replies = os.path.join(config_dir, secretspace_server.HELPER_REPLIES)
    try:
        names = sorted(os.listdir(requests))
    except OSError:
        return 0
    afterwards, answered = [], 0
    for name in names:
        path = os.path.join(requests, name)
        if not REQUEST_NAME.fullmatch(name):
            # A request being written (.part) gets a minute; anything else
            # is not a request.
            try:
                if not name.endswith(".part") or \
                        clock() - os.path.getmtime(path) > 60:
                    os.remove(path)
            except OSError:
                pass
            continue
        try:
            with open(path, "rb") as f:
                data = f.read(secretspace_server.HELPER_MESSAGE_MAX + 1)
        except OSError:
            continue
        finally:
            try:
                os.remove(path)
            except OSError:
                pass
        request = _read_request(data) \
            if len(data) <= secretspace_server.HELPER_MESSAGE_MAX else None
        if request is None:
            reply, then = {"ok": False, "message": "The request cannot be "
                                                   "read."}, None
        else:
            reply, then = dispatch(request, config_dir, "windows", run)
        _log_helper(request if isinstance(request, dict) else {}, reply)
        os.makedirs(replies, exist_ok=True)
        write_atomic(os.path.join(replies, name),
                     json.dumps(reply).encode("utf-8"))
        answered += 1
        if then is not None:
            afterwards.append(then)
    try:
        for name in os.listdir(replies):
            path = os.path.join(replies, name)
            if clock() - os.path.getmtime(path) > 600:
                os.remove(path)
    except OSError:
        pass
    if afterwards:
        sleep(2)                        # the page reads the answer first
        for then in afterwards:
            then()
    return answered


def serve_helper_files(config_dir, run=_run, sleep=time.sleep):
    helper_folders(run, config_dir)
    print("SecretSpace admin helper: watching "
          f"{os.path.join(config_dir, secretspace_server.HELPER_REQUESTS)}")
    sys.stdout.flush()
    while True:
        process_helper_requests(config_dir, run)
        sleep(1)


def helper_command(frozen=None, executable=None):
    """(program, arguments before ours) that run this setup: the Windows
    helper task runs `SecretSpace-Server-Setup.exe admin-helper`."""
    frozen = getattr(sys, "frozen", False) if frozen is None else frozen
    executable = executable or sys.executable
    if frozen:
        return os.path.join(os.path.dirname(executable),
                            "SecretSpace-Server-Setup.exe"), []
    return executable, [os.path.abspath(__file__)]


def install_helper_task(run, config_dir):
    """Windows: the helper's folders and its task (SYSTEM, at startup, kept
    running), started now. Returns what happened."""
    helper_folders(run, config_dir)
    program, prefix = helper_command()
    arguments = subprocess.list2cmdline([*prefix, "--config-dir", config_dir,
                                         "admin-helper"])
    result = run(powershell(
        f"$a = New-ScheduledTaskAction -Execute {ps_quote(program)} "
        f"-Argument {ps_quote(arguments)}; "
        "$t = New-ScheduledTaskTrigger -AtStartup; "
        "$s = New-ScheduledTaskSettingsSet -ExecutionTimeLimit "
        "([TimeSpan]::Zero) -AllowStartIfOnBatteries "
        "-DontStopIfGoingOnBatteries -StartWhenAvailable "
        "-RestartCount 999 -RestartInterval (New-TimeSpan -Minutes 1); "
        "$p = New-ScheduledTaskPrincipal -UserId 'NT AUTHORITY\\SYSTEM' "
        "-LogonType ServiceAccount -RunLevel Highest; "
        f"Register-ScheduledTask -TaskName {ps_quote(HELPER_TASK_NAME)} "
        "-Action $a -Trigger $t -Settings $s -Principal $p -Force | Out-Null; "
        f"Start-ScheduledTask -TaskName {ps_quote(HELPER_TASK_NAME)}"))
    if ok(result):
        return "Admin helper: the task runs (SYSTEM)."
    return ("Admin helper: could not create its task: "
            f"{(result.stderr if result else '').strip()}")


def cmd_admin_helper(args, ask=input, say=print, run=_run):
    """The helper itself (the system runs it, not a person)."""
    if args.platform == "windows":
        serve_helper_files(args.config_dir, run)
    else:
        serve_helper_socket(args.socket or secretspace_server.HELPER_SOCKET,
                            args.config_dir, run)


#: What the menu offers, in order: (label, command).
MENU = (("Change network, port or allowed addresses", "setup"),
        ("Replace the token (sign-up code)", "new-token"),
        ("Show the token (sign-up code)", "show-token"),
        ("Turn HTTPS on (a new certificate)", "tls"),
        ("Admin web page (admins, port)", "admin"),
        ("What the logs keep (addresses, days)", "log"),
        ("Addresses behind a reverse proxy", "public-urls"))


def cmd_menu(args, ask=input, say=print, run=_run):
    """
    Everything in one place: what SecretSpace-Server-Setup.exe shows when it is
    double-clicked. Each choice runs its command, then the menu comes back,
    until Close.
    """
    env_path = os.path.join(args.config_dir, "sync.env")
    close = str(len(MENU) + 1)
    while True:
        current = read_settings(env_path)
        say("")
        say("SecretSpace sync server")
        if "HOST" in current and "PORT" in current:
            say(f"  Listening on {current['HOST']}:{current['PORT']}")
        else:
            say("  Not set up yet.")
        say("")
        for i, (label, _) in enumerate(MENU, 1):
            say(f"  {i}) {label}")
        say(f"  {close}) Close")
        try:
            answer = ask("Choice: ").strip()
        except EOFError:
            return
        if answer == close:
            return
        if not (answer.isdigit() and 1 <= int(answer) <= len(MENU)):
            say(f"Type a number from 1 to {close}.")
            continue
        say("")
        try:
            COMMANDS[MENU[int(answer) - 1][1]](args, ask, say, run)
        except SystemExit as stop:
            # A command that stops (no token yet, a task that cannot be
            # created) says why and returns here instead of closing.
            if stop.code not in (None, 0):
                say(str(stop.code))


COMMANDS = {"setup": cmd_setup, "new-token": cmd_new_token,
            "show-token": cmd_show_token, "remove": cmd_remove,
            "menu": cmd_menu, "migrate": cmd_migrate, "tls": cmd_tls,
            "admin": cmd_admin, "log": cmd_log,
            "public-urls": cmd_public_urls,
            "admin-helper": cmd_admin_helper}


def is_admin(platform):
    if platform == "windows":
        try:
            import ctypes
            return bool(ctypes.windll.shell32.IsUserAnAdmin())
        except (ImportError, AttributeError, OSError):
            return False
    return not hasattr(os, "geteuid") or os.geteuid() == 0


def relaunch_as_admin(argv):
    """
    Windows: ask (the UAC prompt) to run this exe again elevated. True if it
    started. The elevated copy gets a window of its own, so it always
    pauses at the end -- otherwise its answer would vanish with it.
    """
    import ctypes
    params = subprocess.list2cmdline(argv if "--pause" in argv
                                     else ["--pause", *argv])
    # ShellExecute returns a value above 32 on success.
    return ctypes.windll.shell32.ShellExecuteW(
        None, "runas", sys.executable, params, None, 1) > 32


def parse_args(argv):
    parser = argparse.ArgumentParser(description=__doc__.strip().split("\n")[0])
    parser.add_argument("--config-dir",
                        help="where sync.env and the token live (default: "
                             "/etc/secretspace, or %%ProgramData%%\\"
                             "SecretSpace Server on Windows)")
    parser.add_argument("--platform", choices=("linux", "windows"),
                        default=default_platform(), help=argparse.SUPPRESS)
    parser.add_argument("--pause", action="store_true",
                        help="wait for Enter at the end (for a console "
                             "window that would otherwise close)")
    # The admin page's helper runs the commands with this: it restarts the
    # server itself, once the page has its answer.
    parser.add_argument("--defer-restart", action="store_true",
                        help=argparse.SUPPRESS)
    sub = parser.add_subparsers(dest="command")
    setup = sub.add_parser("setup", help="address, port, firewall (default)")
    setup.add_argument("--host", help="listen address; skips the question")
    setup.add_argument("--port", type=int, help="port; skips the question")
    setup.add_argument("--keep", action="store_true",
                       help="reuse the saved address and port without "
                            "asking (an upgrade)")
    # The installer gives this when the server was installed here before.
    setup.add_argument("--installed", action="store_true",
                       help=argparse.SUPPRESS)
    setup.add_argument("--allow-from", action="append", metavar="ADDRESS",
                       help="also let this address or network through the "
                            "firewall, e.g. a PC on another network; "
                            "repeat or comma-separate for more, 'none' "
                            "clears them; skips the question")
    new = sub.add_parser("new-token", help="replace the token (the sign-up code)")
    new.add_argument("--yes", action="store_true",
                     help="do not ask for confirmation")
    sub.add_parser("show-token", help="print the token (the sign-up code)")
    sub.add_parser("remove", help="Windows: remove the task and firewall rule")
    sub.add_parser("menu", help="choose one of the above from a list")
    migrate = sub.add_parser("migrate", help="Linux: give an install from "
                             "before the rename the current names")
    migrate.add_argument("--dry-run", action="store_true",
                         help="only show what would be done")
    migrate.add_argument("--undo", action="store_true",
                         help="put the old names back")
    migrate.add_argument("--yes", action="store_true",
                         help="do not ask for confirmation")
    migrate.add_argument("--root", default="", help=argparse.SUPPRESS)
    tls = sub.add_parser("tls", help="HTTPS: on (a new certificate), off, or "
                         "show what is in use")
    tls.add_argument("action", nargs="?", choices=("on", "off", "show"),
                     default="on")
    tls.add_argument("--yes", action="store_true",
                     help="do not ask for confirmation")
    tls.add_argument("--add-name", metavar="HOST",
                     help="also make the certificate for this address or "
                          "host name")
    admin = sub.add_parser("admin", help="the admin web page: its admins "
                           "and its port")
    admin.add_argument("--store", help="the vault store (default: "
                       "/var/lib/secretspace/store, or the store folder "
                       "beside sync.env on Windows)")
    admin_sub = admin.add_subparsers(dest="admin_action", required=True)
    password = admin_sub.add_parser("password", help="set the password of a "
                                    "web admin (adds it when new)")
    password.add_argument("name", metavar="NAME", help="the admin's name")
    password.add_argument("--password-stdin", action="store_true",
                          help="read the password from one line of standard "
                               "input instead of asking (for scripts)")
    admin_sub.add_parser("remove", help="take a web admin "
                         "away").add_argument("name", metavar="NAME")
    admin_sub.add_parser("list", help="show the web admins")
    admin_sub.add_parser("port", help="the admin page's port (443; 0 turns "
                         "it off)").add_argument("name", metavar="PORT")
    admin_sub.add_parser("networks", help="who may open the page: CIDRs, "
                         "comma-separated, or default (the private "
                         "ranges)").add_argument("name", metavar="CIDRS")
    log = sub.add_parser("log", help="what the logs keep: show it, or "
                         "change it")
    log.add_argument("--addresses", metavar="HOW",
                     help="the addresses devices connect from: full, short "
                          "(the network only) or off")
    log.add_argument("--days", metavar="N",
                     help="remove audit log lines older than N days; 0 = no "
                          "limit")
    urls = sub.add_parser("public-urls", help="behind a reverse proxy: the "
                          "addresses the apps use")
    urls.add_argument("urls", nargs="?", metavar="URLS",
                      help="e.g. https://pass.example.com, comma-separated; "
                           "'none' clears them; without it they are shown")
    # The admin page's privileged helper: the system runs it, not a person.
    helper = sub.add_parser("admin-helper")
    helper.add_argument("--socket", help=argparse.SUPPRESS)
    # No command means setup, with every question asked.
    parser.set_defaults(command="setup", host=None, port=None, keep=False,
                        allow_from=None, yes=False, dry_run=False, undo=False,
                        root="", action=None, admin_action=None, name=None,
                        store=None, password_stdin=False, add_name=None,
                        socket=None, addresses=None, days=None, urls=None,
                        installed=False)
    args = parser.parse_args(argv)
    args.default_dir = args.config_dir is None
    if args.config_dir is None:
        args.config_dir = default_config_dir(args.platform)
    return args


def main(argv=None, ask=input, say=print, run=_run):
    args = parse_args(argv)
    if args.command == "migrate" and args.platform != "windows" \
            and not args.root and not args.dry_run and not is_admin("linux"):
        sys.exit("Run it with sudo: it renames the service and its folders.")
    if args.default_dir and args.command != "migrate" \
            and not is_admin(args.platform):
        sys.exit("Run it as administrator: it writes to "
                 f"{args.config_dir}." if args.platform == "windows" else
                 f"Run it with sudo: it writes to {args.config_dir}.")
    # The menu ends with its own Close choice: no extra "Press Enter".
    if not args.pause or args.command == "menu":
        COMMANDS[args.command](args, ask, say, run)
        return
    # A console window opened for this closes when it ends: show any error
    # before waiting, not after.
    try:
        COMMANDS[args.command](args, ask, say, run)
        code = 0
    except SystemExit as stop:
        if stop.code not in (None, 0):
            say(str(stop.code))
        code = 0 if stop.code in (None, 0) else 1
    try:
        ask("\nPress Enter to close this window.")
    except EOFError:
        pass
    if code:
        sys.exit(code)


if __name__ == "__main__":
    main()
