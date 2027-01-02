# SecretSpace sync server for Windows

[![Latest release](https://img.shields.io/github/v/release/usermaneGermane/SecretSpace-Server-Windows?label=release)](https://github.com/usermaneGermane/SecretSpace-Server-Windows/releases/latest)
[![Licence](https://img.shields.io/github/license/usermaneGermane/SecretSpace-Server-Windows?label=licence)](LICENSE)
[![tests](https://img.shields.io/github/actions/workflow/status/usermaneGermane/SecretSpace-Server-Windows/tests.yml?branch=main&label=tests)](https://github.com/usermaneGermane/SecretSpace-Server-Windows/actions/workflows/tests.yml)
[![build](https://img.shields.io/github/actions/workflow/status/usermaneGermane/SecretSpace-Server-Windows/build.yml?branch=main&label=build)](https://github.com/usermaneGermane/SecretSpace-Server-Windows/actions/workflows/build.yml)
![Platform: Windows 10 | 11](https://img.shields.io/badge/platform-Windows%2010%20%7C%2011-blue)

**SecretSpace is an open-source password manager, and this is its optional
sync server for Windows.** It keeps your devices and shared vaults in step on
your own network, and it only ever holds encrypted vaults: the apps encrypt
everything on your devices, with post-quantum protection for the vault keys.
The apps work without it; you need it only to sync.

**Install:** download `SecretSpace-Server-Installer.exe` from the
[latest release](https://github.com/usermaneGermane/SecretSpace-Server-Windows/releases/latest) and run it on a
PC that stays on (Windows 10 or 11, 64-bit). More in [Install](#install).

| SecretSpace app | Repository | How you get it |
|---|---|---|
| Windows | [SecretSpace-Client-Windows](https://github.com/usermaneGermane/SecretSpace-Client-Windows) | installer from Releases |
| Linux | [SecretSpace-Client-Linux](https://github.com/usermaneGermane/SecretSpace-Client-Linux) | apt, or a .deb from Releases |
| Android | [SecretSpace-Android](https://github.com/usermaneGermane/SecretSpace-Android) | APK from Releases |
| iPhone | [SecretSpace-iOS](https://github.com/usermaneGermane/SecretSpace-iOS) | work in progress: build it yourself |
| Browser extension (Chrome, Edge, Brave, Firefox) | [SecretSpace-Browser](https://github.com/usermaneGermane/SecretSpace-Browser) | fills from the Windows or Linux app |
| **Sync server for Windows** | **SecretSpace-Server-Windows** (this one) | installer from Releases (optional) |
| Sync server for Linux | [SecretSpace-Server-Linux](https://github.com/usermaneGermane/SecretSpace-Server-Linux) | apt, or a .deb from Releases (optional) |

## SecretSpace and other password managers

A rough guide to a few facts side by side (December 2026). They
change, so check each project's own website before you choose.

| | SecretSpace | Bitwarden | KeePassXC | 1Password |
|---|---|---|---|---|
| Open source | yes (GPL-3.0) | yes (GPL-3.0 and AGPL-3.0; some parts under its own licence) | yes (GPL) | no |
| Sync between devices | optional, through a server you run yourself | Bitwarden's cloud, or a server you host yourself | no server: you sync the database file yourself | 1Password's cloud |
| Online account needed | no: the account lives on your device | yes | no | yes |
| Platforms | Windows, Linux, Android, iPhone (in progress), browser extension | Windows, macOS, Linux, Android, iOS, browser extensions, web | Windows, macOS, Linux, browser extension; phones through other KeePass apps | Windows, macOS, Linux, Android, iOS, browser extensions, web |
| Price | free | free plan and paid plans | free | paid subscription |

**Help and contributing:** [questions and ideas (Discussions)](https://github.com/usermaneGermane/SecretSpace-Server-Windows/discussions) · [reporting a security problem](SECURITY.md) · [contributing](CONTRIBUTING.md) · [what changed in each version](CHANGELOG.md).

## In more detail

A place to keep your encrypted vault so two PCs can stay in step. It stores
one blob per vault, numbers each revision, and refuses a write computed against
an old one.

**It cannot read your passwords.** The client encrypts the vault with your
master password before anything is sent, so this server holds AES-256-GCM
ciphertext and no key. There is no password reset here, by design — the only
secret that matters never leaves your devices.

It needs no Python: the installer brings everything with it.

**Which apps it serves.** SecretSpace **6.0 and newer**, on Windows, Linux,
Android and iPhone: accounts and their vaults (*API v2* below). Older apps
are refused and told to update; see [Compatibility](#compatibility).

**SecretSpace 2.x** (Windows 2.x, Linux 0.x) could sync here until 5.1.8.
From 5.1.9 it cannot, and is told why. See
[Vaults of SecretSpace 2.x](#vaults-of-secretspace-2x-519).

This repository is the server for **Windows**. The other parts of SecretSpace
have their own repositories:

| Repository | What it holds |
|---|---|
| [SecretSpace-Client-Windows](https://github.com/usermaneGermane/SecretSpace-Client-Windows) | the app for Windows — what your PCs run |
| [SecretSpace-Client-Linux](https://github.com/usermaneGermane/SecretSpace-Client-Linux) | the app for Linux — from source or a .deb package |
| **SecretSpace-Server-Windows** (this one) | the server for Windows |
| [SecretSpace-Server-Linux](https://github.com/usermaneGermane/SecretSpace-Server-Linux) | the same server for Linux, run by systemd |

## New in 6.1.0: My devices

- **A list of the devices that use an account**, in the apps from 6.1.0 on.
  One that is lost or no longer used can be removed from any other: the
  server refuses it at once, and it deletes the account and its vaults from
  itself the next time it reaches the server. See [My devices](#my-devices-610).
- **What the server learns:** how many devices an account has, and when each
  was added, last logged in, last synced and was removed. Their names and
  types are encrypted.
- **Update the server first, then the apps, one device at a time.** Apps from
  6.0 on go on syncing; they are on the list once they are updated.
- **Restoring an older backup forgets the removals made after it**: see
  [Backups](#backups).

## New in 6.0.0: a login for one server only

- **A login is good for this server and no other.** With what it sent until
  now, an app also signs which server it is connected to. The server checks
  that before it lets anyone in. See
  [Logging in](#logging-in-600).
- **A new password and a recovery are signed as well**, by the account's own
  key.
- **Update the server first, then every device.** Server 6.0 takes only apps
  from 6.0 on. Until a device is updated it does not sync; its vaults open as
  always. Accounts move by themselves at their first sync.
- **Behind a reverse proxy** the admin enters the address the apps use, once:
  see [Behind a reverse proxy](#behind-a-reverse-proxy-600). Without a proxy
  there is nothing to set.
- **Make a backup before the update.** Do not run a 5.x server on the store
  again afterwards: see [Upgrading](#upgrading).

## New in 5.4.0: a security release

- **A stranger can no longer keep you out of your account** with wrong
  passwords: they are counted per name *and* address. See
  [Limits on trying](#limits-on-trying).
- **Rights are checked when a change is made**, not only when its request
  arrives. A removed owner could hold a request open and finish it after the
  removal.
- **Idle connections are ended, and there is a limit on them.** Before 5.4.0
  anyone who reached the port could use them all up.
- **Failed tries have a log of their own** (`attempts.log`) and cannot push the
  logins out of `logins.log`.
- **The folder in `C:\ProgramData` belongs to the administrators.** Before,
  every user of the PC could put files in it. The upgrade repairs an existing
  one by itself: see [Who may touch the folder](#who-may-touch-the-folder-540).

## New in 5.1.10: what the logs keep, and who can ask

- **The logs can hold less.** The addresses devices connect from can be
  shortened to their network or left out, and audit log lines can be removed
  after a number of days. By default nothing changes. See
  [What the server logs](#what-the-server-logs).
- **A stranger learns less about account names.** The calls that need no
  login now answer alike, and take about as long, whether or not a name has
  an account.
- **One address can only try so often.** Failed logins, recoveries and
  sign-ups, and questions about names, are limited per address as well as per
  name. A device that syncs is never counted. See
  [Limits on trying](#limits-on-trying).

## New in 5.1.9: the old 2.x sync is gone

The routes of SecretSpace 2.x, where one token shared by everyone opened
every vault, are gone: they answer **410** and say that a newer SecretSpace is
needed. No 5.x app used them. **Nothing is deleted**: see
[Vaults of SecretSpace 2.x](#vaults-of-secretspace-2x-519). The token stays as
the sign-up code for new accounts.

## New in 5.1.8: the admin page redesigned

The admin web page has a new look: a compact menu in sentence case (on a
phone, a top bar with a *Menu*), names in bold, and plain words instead of
machine values ("Today 15:25", "18 KB"; the exact time stays in a tooltip).
**Status** opens with one health panel, titled "Everything is running" or
the first problem, with a check each for sync, HTTPS and its certificate,
the last backup and the disk (a problem above 85% full); then the server's
facts and small counts that lead to their pages. **Accounts**, **Web
admins**, **Vaults** and **Backups** are lists with a ⋯ menu on each row
(Disable and Delete moved there; their confirmations are unchanged), and a
badge only for an exception: "Not post-quantum yet", "Disabled". Vaults show
their owner, whom they are shared with, their size and last change, and can
be searched. The **Log** groups its events by day, marks only failures, and
folds the raw web requests away. **Network and HTTPS** has four cards, with
the admin networks and firewall sources as chips. What the page does is the
same: every form, password check, CSRF and Origin check and security header
is as before, and nothing changes in the API, the store or the settings.

## New in 5.1.7: one connection per sync

The server keeps a connection open between requests (HTTP/1.1 keep-alive),
so an app syncs over one connection with one TLS handshake instead of one
per request. SecretSpace 5.1.4 for Windows and Linux uses it: on 464 entries
in four vaults over a 40 ms round trip, a sync with nothing to do went from
1.9 s to 0.7 s. Every answer carries its length, a connection idle for 30 s
is closed, at most 64 connections are kept open at once (beyond that each
answer closes its connection, as before), and an app that opens a new
connection for every request — every app before 5.1.4, the Android and
iPhone apps — works exactly as before. Nothing changes in the API, the
store or the settings; the admin web page is unchanged.

## Before you start

You need:

- **A PC that stays on**, with Windows 10 or 11, 64-bit.
- **Its address**, as your other PCs will reach it. Run `ipconfig` on it and
  look for the IPv4 address of the network adapter in use, something like
  `192.168.1.60`. The setup lists them too.
- **A fixed address.** Set a DHCP reservation for this PC in your router.
  If its address ever changes, every PC's sync setting stops working.

The steps below use `192.168.1.60` for the server and `8787` for the port.
**Replace them with yours** — the setup prints your exact address.

## The three files

The server is its own download, **`SecretSpace-Server-Installer.exe`**, separate
from the app's `SecretSpace-Client-Installer.exe`. Either works without the
other: install only the server on the PC that stays on, only the app on the
PCs — or both on one PC.

| File | What it does |
|---|---|
| `SecretSpace-Server-Installer.exe` | **installs** (or upgrades) the server — the download |
| `SecretSpace-Server.exe` | **is** the server; the startup task runs it, you never need to |
| `SecretSpace-Server-Setup.exe` | **changes the settings** — network, port, token (the sign-up code), the admin web page. Installs and unpacks nothing. Its SYSTEM task is also the admin page's helper |

## Install

1. **Run `SecretSpace-Server-Installer.exe`** and allow it to make changes (it
   installs for the whole machine). It is not code-signed, so SmartScreen
   may warn first: **More info → Run anyway**. Near the end it runs
   `SecretSpace-Server-Setup.exe` in a console window, which asks two things:
   - **Which network to listen on.** It lists this PC's networks. Press
     Enter for the default, **every network** (`0.0.0.0`): it works on a
     LAN and behind a VPN at once, and does not care which network comes up
     first at boot. The firewall rule limits who can connect.
   - **The port** the PCs connect on. Press Enter for `8787`, or type
     another from 1024 to 65535.
2. **Note what it prints**: the token (the sign-up code for new accounts),
   and the address to enter on each PC,
   e.g. `http://192.168.1.60:8787`. Then press Enter to close the window.
3. **Connect SecretSpace** on each PC — see [below](#connect-secretspace).

The setup did the rest:

| What | Where |
|---|---|
| the programs | `C:\Program Files\SecretSpace Server\` (`SecretSpace-Server.exe`, `SecretSpace-Server-Setup.exe`) |
| settings, token, vaults, log | `C:\ProgramData\SecretSpace Server\` (`sync.env`, `token`, `store\`, `logs\server.log`) |
| starts with Windows, nobody logged in | Task Scheduler → **SecretSpace Sync Server**, as LOCAL SERVICE |
| firewall | Windows Defender Firewall → inbound rule **SecretSpace Sync Server (TCP *port*)**, open to the networks this PC is on (or just the one you picked); and **SecretSpace Admin Page (TCP 443)**, for the local subnet only |
| the admin web page's helper | Task Scheduler → **SecretSpace Admin Helper**, as SYSTEM; its folders `admin-requests\` and `admin-replies\` |

The token is the sign-up code: whoever has it can make an account here, until
an admin makes another code or closes sign-up on the
[admin web page](#server-admin-web-page-510). It is readable by administrators
and the server only, and never
passed on the command line, which every user on the machine can read.

For a silent install, e.g. for testing:

```
SecretSpace-Server-Installer.exe /VERYSILENT /SUPPRESSMSGBOXES /HOST=0.0.0.0 /PORT=8787
```

## Connect SecretSpace

Get the token, the sign-up code: double-click `SecretSpace-Server-Setup.exe` and choose **Show the
token**, or use the Start Menu shortcut of the same name.

**First device:** in *Settings → Sync → Set up…* enter the address the setup
printed, e.g. `http://192.168.1.60:8787`, and the token as the **sign-up
code**; your account and its vaults are uploaded. **Every other device:**
choose **Sign in from a server** on the login screen, with the same address;
it needs no token.

The token only lets someone make an account here: it opens none. To give people
a code of their own, or to close sign-up, use **Sign-up** on the admin page;
the token then opens nothing.

To check it worked, a `vault.enc` in
`C:\ProgramData\SecretSpace Server\store\_v2\vaults\<id>\` appears after the first sync, and the server log shows the requests. The log
records addresses, usernames and status codes — never the vault, never the
token. See [What the server logs](#what-the-server-logs).

## Changing the network, port or token

That is `SecretSpace-Server-Setup.exe`'s job. Double-click it (it asks for
administrator rights) and it shows where the server listens now, then:

```
  1) Change network, port or allowed addresses
  2) Replace the token (sign-up code)
  3) Show the token (sign-up code)
  4) Turn HTTPS on (a new certificate)
  5) Admin web page (admins, port)
  6) What the logs keep (addresses, days)
  7) Addresses behind a reverse proxy
  8) Close
```

After each choice the menu comes back, so you can change the port and then
show the token, until **Close**. The Start Menu folder **SecretSpace Server** has
a shortcut for each, and one to open the **server log**. From an
administrator terminal, each one directly:

```
"C:\Program Files\SecretSpace Server\SecretSpace-Server-Setup.exe" setup | show-token | new-token | log | public-urls
```

For a script, skip the questions: `… setup --host 0.0.0.0 --port 9443`.

**A new network or port** replaces the firewall rule and restarts the server
by itself. What is left is the new address in Settings → Sync on every
device.

**A PC on another network** — behind a router, or on a VPN this PC is not
part of — is outside the firewall rule, which covers the networks this PC
is on. The setup's third question asks for such addresses (`192.168.0.1`,
or a network such as `10.20.0.0/24`; comma-separated, `-` for none), or from
an administrator terminal: `… setup --keep --allow-from 192.168.0.1`. They
join the same rule, and an upgrade keeps them.

**If the token leaks:** it only lets someone **make an account** on this
server, and only while no admin has made another sign-up code or closed
sign-up. It opens no account and no vault. The quickest answer is **Close
sign-up** on the admin page; or choose **Replace the token**, which asks for
confirmation, writes a new random token, restarts the server and prints the
new value. Devices that already sync are not affected. Look through
**Accounts** on the admin page for any you do not know.

## Server admin web page (5.1.0)

From 5.1.0 the server is managed in a browser, on a web page the server
itself serves: `https://<server>/admin`. It replaces the *Server admin*
window of the 5.0 apps (which now only says where the page is). The setup
stays: everything below can also be done with `SecretSpace-Server-Setup.exe`.

**Set a password, then open the page.** Web admins are not SecretSpace
accounts: each has a name and a password, kept on the server as a scrypt
hash in `C:\ProgramData\SecretSpace Server\store\_v2\admin_web.json`.
Choose **Admin web page** in the setup's menu and type `password NAME`, or
from an administrator terminal:

```
"C:\Program Files\SecretSpace Server\SecretSpace-Server-Setup.exe" admin password NAME
"C:\Program Files\SecretSpace Server\SecretSpace-Server-Setup.exe" admin remove NAME
"C:\Program Files\SecretSpace Server\SecretSpace-Server-Setup.exe" admin list
```

The password is asked twice (`--password-stdin` reads it from one line of
standard input, for a script). Then open `https://<server>/admin` on a PC on
the same network and log in. The browser warns about the certificate the
first time, as it is the server's own: check that its SHA-256 is the one
`"C:\Program Files\SecretSpace Server\SecretSpace-Server-Setup.exe" tls show` prints, then accept it. The page needs HTTPS (**Turn
HTTPS on** in the menu).

**What it does:**

| Page | Shows | Does |
|---|---|---|
| Status | one health panel (sync running since when, HTTPS and the certificate's expiry, the last backup, disk use), then the version and whether an update is out (only when you ask), platform, ports, the apps served, store size, admin networks, and counts of accounts, vaults and backups | check for an update, update, restart |
| Accounts | name, vaults, last login, since when; a badge only for Disabled (and by whom) or Not post-quantum yet | find by name, disable, enable, delete (refused while it is the only owner of a vault others are in) |
| Vaults | your own label for it, its short id, its owner, whom it is shared with (and their roles), size, last change, a badge when a key is not post-quantum yet — not the name, which is encrypted on the devices | find by label, id or member, label it, take a member out, delete a vault (kept in `_v2\deleted`) |
| Sign-up | open or closed, the code | a new code, copy the code, close (or open) sign-up, show the token while it is the code |
| Web admins | names, last login | add, change a password, remove (not yourself) |
| Log | sign-ins, failed logins, every admin action, by day; the last 50 web requests, folded; what the logs keep | show everything, sign-ins, failed or admin actions; search by name, address or action; download as CSV; change what the logs keep (5.1.10) |
| Network and HTTPS | the sync port, the page's port, the certificate (expiry, names, SHA-256), who may open the page (admin networks), extra firewall addresses | change a port, change who may open the page (5.1.6), let an address in or out, make a new certificate (every device then needs the new certificate file) |
| Backups | the backups in `C:\ProgramData\SecretSpace Server\backups` | make one now, delete old ones |

Taking a member out of a vault does not change the vault's key — the server
cannot — so an owner should give the vault a new key from a device after it.

**Vault labels (5.1.5).** A vault's name is encrypted on the devices, so the
page cannot show it. Instead, *Label…* on a vault's row lets a web admin
give it a label of their own (for example "Family"), up to 40 characters,
shown in bold on its row; the vault's short id stays beside it. To
tell which vault is which, compare that short id with the one each app shows
in the vault's settings. A label is kept in `_v2\admin_labels.json`, is
seen only on the admin page and in its log, and is never sent to the apps or
through the sync API. Saving an empty label takes it away; a deleted vault
loses its label.

**How it looks (5.1.8).** The menu is on the left, its pages in groups
(Overview: Status, Log; People: Accounts, Sign-up, Web admins; Data:
Vaults, Backups; System: Network and HTTPS), under the server's name,
address and version; your name and Log out are at its foot. On a phone a
top bar shows the page's name and a *Menu* that opens the same menu. Status
opens with its health panel; Accounts, Web admins, Vaults and Backups are
lists whose rows have a ⋯ menu for what changes or deletes something; the
Log is grouped by day. Times are in words ("Today 15:25", "3 Dec"), with
the exact time in the tooltip, and sizes in KB, MB or GB. What deletes or
changes something opens a small panel under its row first, with the
confirmation in it; every page works without JavaScript (the page's own
small script only adds Copy code and closes a menu or a panel without a
reload). The login page is a green shield, *Log in*, the server's address
and, should you forget the password, the command to type on the server. Like the SecretSpace apps in their dark look: the
same near-black window and cards, the same green for the one main button of
a page and for the page you are on, red for what deletes or refuses, and the
apps' typeface, Manrope. Every colour is one of the apps' own (`theme.py`)
and every text colour meets WCAG AA (4.5:1) on what it is drawn on, which a
test checks. The font ships with the server, in `_internal\admin_assets\` in
the program folder, with its licence (SIL Open Font License,
`Manrope-OFL.txt`); the page serves only those files, at `/admin/fonts/`.
Without them it falls back to the system's own sans-serif.

**Its port and who may open it.** The page listens on **443** (sync stays on
its own port, so no device changes), with the same certificate as the sync
port. The setup opens 443 in Windows Firewall for the local subnet only, and
the page itself answers only **this PC and the private ranges** (10/8,
172.16/12, 192.168/16, fc00::/7, fe80::/10). A connection from anywhere else is
closed at once, before HTTPS (5.4.0; a 403 page before).

```
"C:\Program Files\SecretSpace Server\SecretSpace-Server-Setup.exe" admin port 443                  (or another; 0 turns the page off)
"C:\Program Files\SecretSpace Server\SecretSpace-Server-Setup.exe" admin networks 192.168.1.0/24   (narrow it, or widen it: default,100.64.0.0/10)
"C:\Program Files\SecretSpace Server\SecretSpace-Server-Setup.exe" admin networks default          (back to the private ranges)
```

Both go into `sync.env` (`SECRETSPACE_ADMIN_PORT`,
`SECRETSPACE_ADMIN_NETWORKS`), the task and the firewall rule, and the
server restarts.

**Allowed networks (5.1.6).** *Network and HTTPS → Who may open this
page* edits the same list on the page: from 5.1.8 one chip per network,
whose × takes it out (the one your own address is in has none), and *Add
a network…* for the whole list, up to 16 networks separated by commas, prefilled
with the list in use. It asks for your password again and refuses a list
that leaves out your own address ("You would lock yourself out"), a network
that is not a CIDR, and everyone (`0.0.0.0/0`, `::/0`). The helper's
`set-admin-networks` then runs `admin networks` as SYSTEM, which writes
`sync.env` and the server's task, and restarts the server: log in again in a minute. The change is in the
admin log (`admin_networks_set`).

**Security:**

- Plain HTML and a little JavaScript from the server itself; no external
  scripts, styles or fonts (its font comes from the server too).
  `Content-Security-Policy: default-src 'self'; frame-ancestors 'none'`
  (and `form-action 'self'`), and `Cache-Control: no-store` on every page.
- A login is a `__Host-ssadmin` cookie (`HttpOnly; Secure; SameSite=Strict`),
  kept in memory: it ends after 30 minutes without a click, after 8 hours in
  all, and when the server restarts. It works only from the address that
  logged in.
- Every form carries a per-login token, and every POST must come from the
  page itself (its `Origin`).
- 5 failed logins in 15 minutes, per address and per name, pause logging in:
  30 seconds, doubling with each further failure. Failed logins are logged; a
  pause is one line. A try counts from the moment it arrives, so many at once
  get no more than one after the other (5.4.0).
- Every change is in the log, with the admin's name and address (the address
  as [the log settings](#what-the-server-logs) say).
- What needs administrator rights — a port, the firewall, a new
  certificate, an update, a restart — asks for your password again first.

**The helper.** The server runs as LOCAL SERVICE, never as an administrator.
What needs more goes to the **SecretSpace Admin Helper** task, which the
installer adds: it runs `SecretSpace-Server-Setup.exe admin-helper` as
SYSTEM and takes request files from `C:\ProgramData\SecretSpace
Server\admin-requests`, a folder only SYSTEM, administrators and the server
may write. It takes **only** these actions, checks every argument, and runs
them as the setup's own commands — never a shell:

| Action | What it does |
|---|---|
| `set-port sync N` / `set-port admin N` | the sync port (1024–65535) or the page's (0 = off), then a restart |
| `set-admin-networks CIDRS` | who may open the page (5.1.6): one argument, up to 16 comma-separated IPv4/IPv6 networks such as `10.0.0.0/8,192.168.1.0/24`, only the characters `0-9 a-f A-F : . / ,`, never everyone (`/0`); runs `admin networks`, then a restart |
| `set-log full\|short\|off DAYS` | what the logs keep (5.1.10): the addresses, and the days of the audit lines, 0 (no limit) to 3650; runs the setup's `log`, then a restart |
| `firewall-allow CIDR` / `firewall-remove CIDR` | an extra address or network in the firewall rule (never everyone) |
| `tls-new [HOST]` | a new certificate, also for HOST if given, then a restart |
| `update` | downloads `SecretSpace-Server-Installer.exe` of the newest release from GitHub into a new folder that only administrators can open, checks it against the SHA-256 in that release's `SHA256SUMS.txt`, and runs it silently |
| `restart` | restart the server's task |

Note: LOCAL SERVICE is an account many Windows services share. Any of them
could also drop a request in that folder — as any of them can already read
the store and the token, which LOCAL SERVICE must be able to read. The
helper's fixed list keeps what such a request can do to these actions.

### Who may touch the folder (5.4.0)

Windows lets every user of a PC add files to a folder in `C:\ProgramData`. So
the setup gives `C:\ProgramData\SecretSpace Server` rights of its own, at every
install **and every upgrade**, before it reads anything in it:

- SYSTEM and administrators: everything, and the Administrators group owns it;
- the server (LOCAL SERVICE): reads, and changes only what is in `store\`,
  `logs\`, `backups\` and `admin-requests\`;
- **other users: nothing.** They cannot read the store or the log either. To
  look at the log, open it as administrator.

What it finds there that another user made is not believed: sessions and
helper requests are deleted; a `sync.env`, `token`, certificate, admin list or
sign-up code is renamed to `….untrusted-<time>` and made new; a link is removed; anything
else is kept and named in `logs\setup.log`. A file that a member of the
Administrators group put there counts as yours. If the whole folder was made
by another user before the first install, it is moved aside and not used.

To see the rights: `icacls "C:\ProgramData\SecretSpace Server"`.

## Upgrading

Run the newer `SecretSpace-Server-Installer.exe`. It stops the server, replaces
the program files, keeps the network, port and token without asking, and
starts the server again — it is not the way to change the port.

**Upgrade the server before the apps.** SecretSpace 6 does not sync with a
server older than 6.0.0, and a master password should not be changed
against a server older than the app.

**Before the update to 6.0.0, make a backup** (**Backups** on the admin page).
Then the server, then the apps. The store needs no conversion. Going back is
another matter: a 5.x server does not know the login's signature, and a
password changed there leaves an account that 6.0 cannot let in any more
(recovering it with its 12 words puts that right). So if you must go back,
restore the backup from before the update, and never run a 5.x server on a
store that 6.0 has used.

**6.1.0** needs nothing of that. But a 6.0 server on the same store knows no
removed devices: one you removed could log in there again.

## Upgrading a server from before 2.1.0

Up to 2.0.0 a server carried the project's old name inside: the programs
`PassMan-Server.exe` and `PassMan-Server-Setup.exe`, the task and firewall
rule *PassMan Sync Server*, and its data in `%ProgramData%\PassMan Server`.

Run `SecretSpace-Server-Installer.exe` 2.1.0 as for any upgrade. It does the
move by itself:

- the two old programs and the old Start Menu folder are removed;
- `%ProgramData%\PassMan Server` is moved to `%ProgramData%\SecretSpace
  Server` (the same disk, so nothing is copied);
- the old task and firewall rule are removed and made again as
  *SecretSpace Sync Server*, with the same network, port and extra
  addresses;
- the settings file gets the current names of its keys.

**The port, the token and the vaults do not change.** The current server
serves SecretSpace 5.0 and newer; vaults of 2.x apps are kept but no longer
synced ([why](#vaults-of-secretspace-2x-519)). Afterwards
`curl.exe http://127.0.0.1:8787/health` (with your port) names
`"service": "secretspace-sync"` and lists `"format-2"` among its features.

If something has the old data folder open, the installer stops and says so;
close it and run the installer again. The way back is the 2.0.0 installer
and renaming the data folder back by hand.

## Uninstalling

Settings → Apps → **SecretSpace Server** removes the programs, the two tasks and the
firewall rules, and **keeps** `C:\ProgramData\SecretSpace Server` — your vaults.
Delete that folder yourself if you are sure.

## Troubleshooting

**Start here if a PC cannot connect.** Check the server side first — most
failures are simply that nothing is running:

- Task Scheduler → **SecretSpace Sync Server** should be *Running*.
- The server log (Start Menu → SecretSpace Server → Server log) says why it
  stopped, if it did.
- On the server itself, in PowerShell:
  `curl.exe http://127.0.0.1:8787/health` should answer
  `{"ok": true, "service": "secretspace-sync"}`. (Use `curl.exe` — plain `curl`
  in PowerShell is an alias for something else. If the server listens on
  one network only, use that address instead of `127.0.0.1`.)

From the PC, `Test-NetConnection 192.168.1.60 -Port 8787` tells a blocked
port (`TcpTestSucceeded: False`) from an unreachable machine. Windows
answers no ping by default, so trust the TCP line over `PingSucceeded`. A
refused connection can take about 20 seconds to fail — Windows retries before
giving up — so a slow failure does **not** by itself mean a firewall is
dropping it.

| Symptom | Likely cause |
|---|---|
| Task not running; local `curl.exe` refused | Start it in Task Scheduler, then read the server log if it will not stay up |
| `curl.exe` works on the server but not from a PC | The firewall rule: check **SecretSpace Sync Server** in Windows Defender Firewall covers the PC's network, or run the setup again |
| PC and server on different networks | Compare `ipconfig` on both; a VPN address and a LAN address are not the same network |
| Server log: an address this PC no longer has | The network changed. Run the setup and pick again — every network (`0.0.0.0`) avoids this |
| `Address already in use` in the log | Something else on the port. Pick another port in the setup |
| SecretSpace: "Bad or missing sign-up code" | A stray space or line break when pasting; copy it again. Or the code was replaced: see **Sign-up** on the admin page |
| SecretSpace: "This server does not know the address you use" | There is a reverse proxy in front of the server: enter its address, see [Behind a reverse proxy](#behind-a-reverse-proxy-600). If there is none, someone may be between the device and the server: do not use that connection |
| SecretSpace: "This server needs SecretSpace 6.0.0 or newer" | Update the app on that device |
| SecretSpace: "no longer syncs SecretSpace 2.x vaults" | The app is a 2.x one: see [Vaults of SecretSpace 2.x](#vaults-of-secretspace-2x-519) |
| SecretSpace: "Could not reach …" | Wrong address or port in Settings → Sync, the PC is on another network, or the firewall is blocking it |
| It worked, then stopped | The server's address changed — see below |
| SecretSpace asks for a master password when you press Sync | Expected after a password change on another PC (or on this one while offline) — see [Changing the master password](https://github.com/usermaneGermane/SecretSpace-Client-Windows#changing-the-master-password-of-a-vault-you-sync) |

## If the server's address changes

Listening on every network (`0.0.0.0`), the server itself needs nothing.
Three other things do:

1. **Firewall.** With every network, nothing: the rule allows whichever
   networks this PC is on at the time (Windows' "local subnet"). If you
   picked one network, run the setup again and pick the new one; it
   replaces the rule and restarts the server.
2. **Every device.** Open Settings → Sync and change the address; leave the
   token empty.
3. **A DHCP reservation**, so it does not change again.

## Removing a vault

Delete a shared vault in an app (its owner can), or on the admin page's
**Vaults**: it disappears from every device at the next sync and is kept in
`_v2/deleted`. The personal vault goes with its account: **Accounts →
Delete** on the admin page.

## Vaults of SecretSpace 2.x (5.1.9)

A 2.x app kept one vault per user on the server, in `C:\ProgramData\SecretSpace Server\store\<name>\`,
beside `_v2`. From 5.1.9 the server no longer reads, changes or deletes
those folders, and no app can reach them. They stay, history included, and the
backups made on the admin page still include them.

To go on with such a vault: install SecretSpace 5 on a PC, make an
account, and choose **Import → A 2.x vault file**. Take the vault from the
PC that had it or, if that is gone, a copy of `vault.enc` from its folder
on the server. It opens with its 2.x master password, and is only read.

Once you are sure that nobody needs one any more, you may delete its folder.
Never delete `_v2`: it holds the accounts and their vaults.

## LAN or VPN

Nothing in the server cares which. What changes is the address your PCs type
into Settings → Sync: the server's LAN address, e.g.
`http://192.168.1.60:8787`, or its address *on the VPN*. With every network
(`0.0.0.0`), both work at once, and the firewall rule follows whichever
networks this PC is on.

## Plain HTTP

Your vault is encrypted before it leaves your PC, so nothing on the network
can read your passwords whether or not TLS is on. What plain HTTP exposes is
the login: someone on the same network could capture it and act as your
account on the server — read or overwrite the encrypted blobs, never decrypt
them. On a home network or a VPN you trust, that may be acceptable; HTTPS
closes it.

**Turn HTTPS on** from the Start Menu (*SecretSpace Server → Turn HTTPS
on*), or in an administrator console:

```
"C:\Program Files\SecretSpace Server\SecretSpace-Server-Setup.exe" tls
```

It needs `openssl`, which Git for Windows brings
(`C:\Program Files\Git\usr\bin` on the `PATH`). It makes a certificate
for the addresses this PC is reached at (an EC P-256 key, valid ten years),
keeps it in `%ProgramData%\SecretSpace Server` (`server.key` readable by the
service account only), points the startup task at it and restarts the
server. Then, on each device:

1. Copy `server.crt` from that folder to the device. It is not secret; the
   key never leaves this PC.
2. In SecretSpace, *Settings → Sync → Set up…*: change the address to
   `https://…` (same address and port) and choose the copied file as the
   certificate file. The app keeps your vaults' sync state: it is the same
   server.

The app **pins** that certificate, so a machine pretending to be the server
is refused. `tls show` says what is in use, `tls off` goes back to plain
HTTP, `tls` again makes a new certificate (every device then needs it).

### Behind a reverse proxy (6.0.0)

Every login is signed for the server the app is connected to. With HTTPS on
here that is this server's certificate, and nothing has to be set.

A reverse proxy (nginx, Caddy, Traefik) ends the HTTPS connection itself, with
its own certificate, which this server cannot see. Tell the server the address
the apps use:

```
"C:\Program Files\SecretSpace Server\SecretSpace-Server-Setup.exe" public-urls https://pass.example.com    (set it, and restart)
"C:\Program Files\SecretSpace Server\SecretSpace-Server-Setup.exe" public-urls                            (show it)
"C:\Program Files\SecretSpace Server\SecretSpace-Server-Setup.exe" public-urls none                       (clear it)
```

- Several addresses: separate them with commas. Without a port, 443 is meant
  (80 for `http://`). A path (`https://example.com/secretspace`) is not
  possible.
- It is the address as it is typed in Settings → Sync, not the one the proxy
  uses to reach this server. A name with other letters than a-z goes in its
  `xn--` form.
- With HTTPS on here as well, devices may use either way: straight to the
  server, or through the proxy.
- Without HTTPS here, once an address is set only the listed ones work. A
  device that also connects directly needs that address in the list too
  (`http://192.168.1.50:8787`).
- Without the setting, an app behind a proxy is told "This server does not know
  the address you use", with the command to run. That comes only after a right
  password, so it tells a stranger nothing.
- The proxy must pass requests on as they are. It also makes everyone one
  address for the [limits on trying](#limits-on-trying).

**Addresses behind a reverse proxy** in the setup's menu does the same. The
setting is `SECRETSPACE_PUBLIC_URLS` in `sync.env`, and the setup puts it in
the server's task.
The admin page shows it under **Network and HTTPS**.

**Plain HTTP has no certificate to sign**, so there the signature protects
only as far as the address goes: use HTTPS wherever you can. If you stay on
HTTP, set the addresses the devices use with `public-urls`: then a login made
for another address is refused here.

## API

Every route but `/health` and those marked *anyone* below needs
`Authorization: Bearer <session>`.
An app says what it is in `X-SecretSpace-Client: windows/4.7.0`; one older
than `min_client` gets `426` with the reason. An app that sends no such header
(before Windows 4.7 / Linux 2.6) is not refused this way. From 6.0.0,
`min_client` is 6.0.0 for every kind of app (see
[Logging in](#logging-in-600)).

| Route | Method | Purpose |
| --- | --- | --- |
| `/health` | GET | liveness, this server's version and the oldest apps it takes (`min_client`); no token needed |
| `/v2/...` | | accounts, sessions and vaults: see *API v2* below |
| `/vault/...` | any | the routes of SecretSpace 2.x, gone since 5.1.9: **410** with `{"error": "..."}`, the same for every method, with a token or without, whether or not a vault of that name is stored |

Any other path is **404**. `"api": [2]` in `/health` names the APIs served; up
to 5.1.8 it was `[1, 2]`, 1 being the 2.x routes.

### Two formats, side by side (2.1.0)

SecretSpace 4 writes accounts and vaults in a new format (the same
cryptography; new markers and labels, which no longer carry the project's
old name). The server cannot read either, but it can tell them apart by
their first four bytes, and it keeps a few rules so that nobody is locked
out by someone else's update:

- An account's **format** is 1 until its app sends its keyset in the new
  form (`PUT /v2/me/keyset`), then 2. `GET /v2/me` and the members list of
  a vault say which. **A converted account never goes back**: a device that
  still sends the old form is told to update.
- A **vault** is stored in the new form only when every member's account
  is converted. Until then it stays in the old form, and every member,
  converted or not, reads and writes it that way.
- Once a vault is stored in the new form it takes no upload in the old one,
  and no new member whose account is not converted.
- The recovery copy may stay in the old form after a conversion: it opens
  only with the 12 words, so the app converts it when the owner types them.
- `/health` lists the feature `"format-2"`.

The names from before the rename are still **read**, never written: the
headers `X-PassMan-Key-Generation` / `X-PassMan-Drop-History` from older
apps, and `PASSMAN_HOST` / `PASSMAN_PORT` / `PASSMAN_TOKEN` in the
environment or an older settings file. They will go in a later major version.x
routes in a later major version.

### Post-quantum keys (2.5.0)

The first step towards protecting shared vaults against a future quantum
computer. The server does no post-quantum maths: it checks lengths, stores
the values and hands them back. The devices make and check everything.

- `PUT /v2/me/pq-keys` stores the account's **ML-KEM-768** public key (1184
  bytes), its **ML-DSA-65** public key (1952 bytes), an Ed25519 signature
  over both by the account's signing key (64 bytes) and an ML-DSA-65
  signature over the same (3309 bytes). They may also come at sign-up, all
  four or none. **Set once**, like the signing key: the same values again
  change nothing, different ones are refused (**409**). The server does not
  check the signatures; a contact's device does, against the signing key it
  already trusts, so a server that swaps the keys is caught.
- `GET /v2/me` and `GET /v2/accounts/<user>/public-key` return the four
  fields, `""` while the account has none.
- A **wrapped vault key** (at vault create, add member and `rotate`) is
  either classic, 93 bytes, or **hybrid** (X25519 + ML-KEM-768), 1181 bytes
  starting with the byte 3. Any other length is refused (**400**). One
  vault may hold both kinds at once. A rotate for 50 members with hybrid
  keys is about 100 KB, far under the 8 MiB body limit.
- `/health` lists the feature `"pq1"`.

### Post-quantum signatures (2.6.0)

Step 2a: every wrapped vault key may carry, beside its Ed25519 signature
(`key_sig`), an **ML-DSA-65** signature by the same signer over the same
message (`key_sig_pq`, 3309 bytes). The server only checks the length; the
devices verify it.

- `key_sig_pq` comes with `key_sig` at vault create and add member, as
  `key_sigs_pq` (keyed like `key_sigs`, optional) in `rotate`, and in
  `PUT /v2/vaults/<id>/key-sig`. `""` or absent means none. One without a
  `key_sig` beside it is refused (**400**).
- `/v2/me` returns `key_sig_pq` with each vault, next to `key_sig` and
  `key_signer` (`""` when there is none).
- **No stale signatures:** whenever a member's wrapped key or `key_sig` is
  replaced, `key_sig_pq` becomes the one sent with it, or `""`. A rotate from
  an older app therefore leaves no ML-DSA signature over an old key.
- `POST /v2/vaults/<id>/key-sig-pq` lets the key's signer add the ML-DSA
  signature to a key signed before (back-fill), once.
- A rotate for 50 members with hybrid keys and both signatures is about
  300 KB, far under the 8 MiB body limit.
- `/health` lists the feature `"pq2"`.

### Logging in (6.0.0)

To log in, an app needs two things: the **Login Key**, as before, and a
**signature** (Ed25519) that names the server the app is connected to. The
login's key pair comes from the master password and the Secret Key, like the
Login Key but apart from it; the server has only the public half
(`login_public`).

1. `GET /v2/challenge` gives a one-time number.
2. The app signs the text below, which holds that number, the certificate it
   sees on this very connection, and the address it uses.
3. `POST /v2/login` with the Login Key and the signature opens a session.

What is signed, six lines of UTF-8 with a line feed between them and none at
the end:

```
SecretSpace 6 <what>     login | login key | recover
<username>               as the account is spelled on the server
<nonce>                  as the server sent it
<certificate>            SHA-256 of the server's certificate (DER), 64 small hex digits; "-" without HTTPS
<origin>                 scheme://host:port: small letters, always with the port, IPv6 in [ ], no path
<extra>                  login:     -
                         login key: login_public, as sent
                         recover:   login_public, the SHA-256 of keyset and that of recovery (hex, of the
                                    base64 text), with one space between them
```

`login` is signed by the login's key pair; `login key` (for
`PUT /v2/me/login-key` and `PUT /v2/me/keyset`) and `recover` by the account's
signing key, which its devices keep in the sealed keyset. The request carries
`nonce`, `certificate`, `origin` and `signature` (base64) as signed.

- **Which server is meant.** With HTTPS on here, `certificate` must be this
  server's own; `origin` is not looked at. With
  [public addresses](#behind-a-reverse-proxy-600) set, `origin` must be one of
  them; with both, either is enough. With neither, only plain HTTP (`-`) is
  taken. If just this does not fit, the answer is **421** and says what the
  admin sets; it does not count as a wrong try.
- **A one-time number** is good once and for 120 seconds, on this server and
  until it restarts. Otherwise **412**: ask for a new one and send the request
  again. The server keeps none that was not used.
- **One answer**, **401**, for a wrong Login Key, a wrong signature, a name
  with no account and a disabled account, after the same work.
- **Accounts from before 6.0** have no `login_public` yet. For them the right
  Login Key opens a session that can only read what a device needs to open the
  keyset (`GET /v2/me`: `username`, `keyset`, `kdf`, `format`,
  `personal_vault`, `login_public`), hand in the public key
  (`PUT /v2/me/login-key` or `/v2/me/keyset`) and log out; anything else is
  **403**. The answer to the login says `"enrol": true`. The app does this by
  itself at its next sync.
- **Sessions from before the update end** with it: the apps log in again.
- `login_public` and `signing_key` must be real Ed25519 public keys. The
  server checks signatures in plain Python (RFC 8032) and never signs
  anything.
- `/health` lists the feature `"login-sig"`.
- `tests/login-vectors.json` has worked examples with fixed keys, made by
  `tests/make_login_vectors.py`.

### My devices (6.1.0)

Each app makes a random **number** for an account on a device (16 bytes, 32
hex digits) and sends it with every login as `device`. It says which device
this is and proves nothing: a login still takes all of
[Logging in](#logging-in-600). Logs hold only its first 8 characters.

- **The list** is in `_v2/devices/<name>.json`: for each device when it was
  added, last logged in and last synced, and two texts sealed by the apps, its
  name and its type and version. The server cannot read those. At most 50; a
  further one pushes out the one that logged in longest ago, which is only
  forgotten and comes back at its next login.
- **Apps 6.0** send no number and work as before. The list says only when one
  last logged in (`older_app_at`).
- **Removing** takes the signature of the account's signing key, which only
  its devices have, over four lines of UTF-8 with a line feed between them and
  none at the end:

  ```
  SecretSpace 6 remove device
  <username>      as the account is spelled on the server
  <device>
  <removed_at>    2027-01-02T15:30:00Z
  ```

  The device checks it with its own copy of the key before it deletes
  anything. So a dishonest server can refuse a device, but cannot make it
  delete an account.
- **From then on** the device's sessions are over, a change it had under way is
  refused, and a login with its number is **410** with the order, before the
  password is looked at. It can also ask without a login
  (`/v2/device-status`), as its password is often an old one. The last 500
  removed devices are remembered.
- **What it does not do.** A device that stays offline keeps its encrypted
  copy. Someone who has the master password **and** the Secret Key can log in
  as a new device: change the master password against that. "Deleted from the
  device" is what the device said, not proof.
- **A list that cannot be read** stops no login and no sync, and is left as it
  is: the calls about devices answer **503**, and the server's log has one
  line about it. Until it is put right (from a backup, or by deleting the
  file, which forgets every device and removal), **removed devices are not
  refused**.
- A new password and a recovery keep the list. It goes with a deleted account.
- `/health` lists the feature `"devices"`. `tests/device-vectors.json` has
  worked examples with fixed keys, made by `tests/make_device_vectors.py`.

### SecretSpace Server 5.0: post-quantum only (5.0.0)

Step 4 of the post-quantum plan. From 5.0 every vault key the server takes
is wrapped post-quantum and signed with ML-DSA too, so a copy of the server's
store (or of a backup) made from now on cannot be opened later with a
quantum computer. All six SecretSpace apps (both clients, both servers,
Android and iPhone) become 5.0.0 together.

- **Apps 5.0.0 or newer only** (6.0.0 from 6.0). `min_client` was `5.0.0` for `windows`,
  `linux`, `android` and `ios`. An app that sends its version
  (`X-SecretSpace-Client`) and is older gets **426**: "This server needs
  SecretSpace 5.0.0 or newer on this device. Update SecretSpace to 5.0.0 or
  newer, then sync again. Nothing was changed." Those apps also read
  `min_client` from `/health` first and stop with the same words before they
  send anything. An app from before Windows 4.7 / Linux 2.6 sends no version
  and is not refused up front, but the rules below refuse everything it
  would write.
- **Only hybrid wrapped keys are written.** Vault create, add member and
  `rotate` take only the 1181-byte hybrid wrap (first byte 3). A 93-byte
  classic one is refused (**400**, "… is not post-quantum. This server needs
  SecretSpace 5.0 or newer …"). Classic copies already stored are still
  served, and the members list still marks them `classic`, until the vault
  gets a new key: a 5.0 app gives it one by itself once every member has
  post-quantum keys.
- **`key_sig_pq` with every wrapped key.** Vault create, add member and
  `PUT /v2/vaults/<id>/key-sig` need both `key_sig` and `key_sig_pq`;
  `rotate` needs `key_sigs` and `key_sigs_pq` naming exactly the members who
  stay, none of them empty. **400** otherwise. The back-fill
  (`POST /v2/vaults/<id>/key-sig-pq`) is unchanged, for keys signed before.
- **Sign-up carries the four post-quantum fields** (`mlkem_public`,
  `mldsa_public`, `pq_sig`, `pq_sig_mldsa`); without them it is **400** and
  no account is made. `PUT /v2/me/pq-keys` stays: an account from before
  5.0 publishes its keys at its first sync with a 5.0 app.
- **Sharing needs post-quantum keys.** Adding an account that has none is
  **409**: "“NAME” has to update SecretSpace to 5.0 and sync once before a
  vault can be shared with them." Members already in a vault keep their
  place, and their role can still be changed.
- `/health` says version `5.0.0` and lists the feature `"pq-only"`; the
  earlier features stay.
- **Updating:** update the server and every device to 5.0. A device still
  on 4.x (Windows), 2.x (Linux), 1.x (Android) or 0.x (iPhone) stops syncing
  until it is updated; nothing is lost, its vaults stay on the device. A
  5.0 app that comes straight from any older version works: it reads the
  classic copies, publishes its keys, adds the missing signatures and
  upgrades the vaults it owns.

### API v2: accounts

Server **2.0** adds accounts for SecretSpace 3 (Windows 3.0.0, Linux
1.0.0). The paragraphs below name the test version in which each part
arrived; 2.0.0 has all of them. It sat beside the routes
of 2.x, which ended in 5.1.9. The server never
sees a master password, a Secret Key or a vault key: an account is the
client's **Login Key** (stored as a salted scrypt hash), its public key, and
its keyset and recovery copy, both sealed on the device. A vault is a blob
like a 2.x one, with the same revision, `If-Match` and history rules.

| Route | Method | Who | Purpose |
| --- | --- | --- | --- |
| `/v2/prelogin/<user>` | GET | anyone | the Argon2id salt and cost a device needs to turn the master password into keys. A name with no account gets a made-up, stable answer of the same shape, with a spelling of its own, as an account has. **429** when the address asked too often (5.1.10) |
| `/v2/challenge` | GET | anyone | a one-time number for one signature: `{nonce}`, good for 120 seconds (6.0.0). **429** when the address asked too often |
| `/v2/accounts` | POST | the sign-up code: the server's **token** until an admin sets one | make an account (and its personal vault). From 6.0.0 `login_public` and `signing_key` are required: Ed25519 public keys, 32 bytes in base64 (**400** otherwise) |
| `/v2/login` | POST | anyone | the Login Key and the login's signature (6.0.0) → a session, valid 12 hours: `{username, login_key, nonce, certificate, origin, signature}` → `{session, username, expires_in, enrol}`. From 6.1.0 optionally `device`, the device's number (32 small hex digits; **400** in another form); a removed one gets **410** with `removed`, the order, whatever its password: see [My devices](#my-devices-610). **401** for a wrong key, a wrong signature or no such account, **412** for a one-time number that is too old or used, **421** when only the server's address is unknown here; see [Logging in](#logging-in-600). Too many wrong tries, whether or not the name has an account, are **429**: see [Limits on trying](#limits-on-trying). **413** for a body over 64 KB |
| `/v2/logout` | POST | session | end this session |
| `/v2/me` | GET | session | the account: public key, signing key, the login's public key (`login_public`, 6.0.0), post-quantum keys (`mlkem_public`, `mldsa_public`, `pq_sig`, `pq_sig_mldsa`; `""` until set), `can_recover` (whether a recovery proof is stored), keyset, recovery copy and its signature (`recovery_sig`, 5.4.0; `""` when it has none), its vaults (each with its role, key generation and member count) |
| `/v2/me/keyset` | PUT | session | a new master password: new keyset and Login Key; every other session of the account ends. From 6.0.0 also `login_public`, with `nonce`, `certificate`, `origin` and a `signature` by the account's signing key, as for `login-key`: `{login_key, keyset, login_public, nonce, certificate, origin, signature}` |
| `/v2/me/login-key` | PUT | session | the login's public key of an account from before 6.0.0: `{login_public, nonce, certificate, origin, signature}`, signed by the account's signing key; an account that has none on the server sends `signing_key` along. The session can then do everything. The same key again is **200**, another one **409** (it comes with a new password); **403** for a wrong signature, **412** and **421** as for a login (6.0.0) |
| `/v2/device-status` | POST | anyone | was this device removed from the account? `{username, device}` → `{removed}`: the order `{device, removed_at, signature}`, or `null` for a live number, an unknown one and a name with no account. **400** for a bad form, **429** when the address asked too often (6.1.0) |
| `/v2/device-removed` | POST | anyone | a removed device says that it deleted the account from itself: `{username, device}` → `{}`, whether or not there is such a device. **400** and **429** as above (6.1.0) |
| `/v2/me/devices` | GET | session | the account's devices: `{this, devices, removed, older_app_at}` (6.1.0) |
| `/v2/me/device` | PUT / DELETE | session | the session's own device. PUT `{name, about, synced}`, all optional: its sealed name (taken only when it has none yet), its sealed type and version, and `true` after a complete sync → `{name}`, the stored one; **409** when the login named no device or it is not on the list any more. DELETE takes it off the list, at log out; **200** also when it was not there (6.1.0) |
| `/v2/me/devices/<device>/name` | PUT | session | rename a device on the list: `{name}`, sealed → `{name}`. **404** for any other number (6.1.0) |
| `/v2/me/devices/<device>/remove` | POST | session | remove a device: `{removed_at, signature}`, signed by the account's signing key. Its sessions end at once. **400** for the own device, **404** for an unknown one, **403** for a wrong signature, **200** and nothing changed when it was removed before (6.1.0) |
| `/v2/vaults/<id>` | GET / PUT | session, member | the vault blob with its metadata (`blob: null` if nothing is stored yet); PUT: owner or editor, a vault file naming this vault (see *Uploads* below) |
| `/v2/vaults/<id>/meta` | GET | session, member | its metadata |
| `/v2/vaults` | POST | session | make a further vault, owned by the caller (**201**): `{id, name, wrapped_key, key_sig, key_sig_pq}` (from 5.0.0 the hybrid wrap and both signatures are required). **400** for a bad id, name or key, **409** if the id is in use, **403** past 50 vaults |
| `/v2/vaults/<id>/name` | PUT | session, owner | change the vault's name (not for the personal vault) |
| `/v2/vaults/<id>` | DELETE | session, owner | delete the vault (not the personal one, which goes with the account); it disappears for every member |
| `/v2/me/signing-key` | PUT | session | set the public key the account signs its changes with: `{signing_key}`, 32 bytes in base64. Once only: the same key again is **200**, another one **409**, a wrong length **400** |
| `/v2/me/pq-keys` | PUT | session | set the account's post-quantum keys: `{mlkem_public, mldsa_public, pq_sig, pq_sig_mldsa}`, 1184, 1952, 64 and 3309 bytes in base64. Once only: the same four again are **200**, any other **409**, a wrong length or a missing field **400** (see *Post-quantum keys* below) |
| `/v2/accounts/<user>/public-key` | GET | session | another account's public key and signing key, and its name as the server spells it (the lookup ignores letter case). **404** for an unknown name. From 2.6.0 (Linux) / 2.5.0 (Windows) also its post-quantum keys (`""` until set) |
| `/v2/recovery/<user>` | GET | anyone | the account's recovery copy: `{username, recovery}`, with the name as the server spells it (the lookup ignores letter case). A name with no account, or a disabled one, gets a made-up, stable copy of the same shape. **400** for an invalid name, **429** as for the pre-login |
| `/v2/recovery` | POST | anyone | recover the account: `{username, recovery_proof, login_key, login_public, keyset, recovery, nonce, certificate, origin, signature}` (the last four and `login_public` from 6.0.0; signed by the account's signing key). **200** with the right proof and signature; **412** and **421** as for a login; **401** for a wrong proof, a wrong signature, an unknown name, a disabled account or one with no proof stored yet (the same message for all; the last was a **409** up to 5.1.9); **400** for a bad input (a proof or Login Key that is not 32 bytes, a keyset that is a recovery copy or the other way round); **429** after too many wrong tries. An optional `recovery_sig` as in `PUT /v2/me/recovery` |
| `/v2/me/recovery-proof` | PUT | session | store the recovery proof (hashed): `{recovery_proof}`, 32 bytes in base64. Once only: the same proof again is **200**, another one **409**, a wrong length or bad base64 **400** |
| `/v2/me/recovery` | PUT | session | a new 12-word phrase: `{recovery}`, the keyset sealed under it. **400** if it is not a recovery copy (kdf byte 0); the old phrase then opens nothing. Optional from 5.4.0: `recovery_sig`, the account's signature of the copy, base64, at most 8 KB. The server keeps it and gives it back in `/v2/me`, unchecked; a copy sent without one removes the old one. Sign-up and recovery take it too |
| `/v2/vaults/<id>/members` | GET | session, member | who is in the vault: `key_generation` and a list of `{username, role, added_by, added_at}`, sorted by name |
| `/v2/vaults/<id>/members/<user>` | PUT | session, owner | add a member or change a role: `{role, wrapped_key, key_sig, key_sig_pq}` (from 5.0.0 the hybrid wrap and both signatures are required for a new member, and **409** when that account has no post-quantum keys). `role` is `owner`, `editor` or `reader`; `wrapped_key` is needed for a new member and ignored for an existing one. **400** for a bad role or key or for a personal vault, **404** for an unknown account, **403** past 50 members, **409** when it would leave the vault without an owner |
| `/v2/vaults/<id>/members/<user>` | DELETE | session, yourself | leave the vault. **409** for its only owner. Anyone else is removed with `rotate` (an owner who tries this gets **400**) |
| `/v2/vaults/<id>/rotate` | POST | session, owner | change the vault's key, and remove members in the same call: `{generation, remove, wrapped_keys, name, blob, revision}` (see below) |
| `/v2/vaults/<id>/log` | GET | session, owner | the vault's log: `{lines}`, oldest first, the newest 200 |
| `/v2/vaults/<id>/key-sig` | PUT | session, member | sign the wrapped key you already hold: `{key_sig}`, 64 bytes in base64 (from 2.7.0 (Linux) / 2.6.0 (Windows) optionally with `key_sig_pq`, 3309 bytes; required from 5.0.0). Only while that key has no signature (**409** otherwise) |
| `/v2/vaults/<id>/key-sig-pq` | POST | session, the key's signer | add the post-quantum signature to a wrapped key that has only its classic one: `{member, key_sig_pq}`, 3309 bytes in base64. Only the account that signed that member's key (`key_signer`), only when the key has a `key_sig`, and only once: the same signature again is **200**, another **409**; **409** too for a key without `key_sig`, **403** for a member who did not sign it, **404** for a name not in the vault, **400** for a wrong length. From 2.7.0 (Linux) / 2.6.0 (Windows) |

Sessions are sent as `Authorization: Bearer <session>`. The server's token
is not a session and opens no account. A vault you are not a member of
answers 404, the same as one that does not exist.

**Uploads.** `PUT /v2/vaults/<id>` takes `{"blob": "<base64>"}` and requires
`If-Match: <revision>` — the revision you merged against. Two optional
headers: `X-SecretSpace-Key-Generation: <n>` is stored as it is, and
`X-SecretSpace-Drop-History: 1` discards every earlier revision. The answer
is **200** with the new metadata `{revision, sha256, updated_at, size,
key_generation}`, **409** if the vault has moved on (pull, merge again,
retry), or **428** if `If-Match` was missing on a vault that already exists. A
first push may omit it; `If-Match: *` overwrites whatever is there, which the
client never sends.

Server **2.0.0-alpha.2** lets an account hold **several vaults**: the
personal one, which every account has, and up to **50** more (`MAX_VAULTS_PER_ACCOUNT`
in `secretspace_server.py`). The client makes a vault's id and key. A vault's
name arrives sealed under that key and the key arrives wrapped to the owner's
public key, so the server can read neither; it only stores them and hands
them back in `/v2/me`, where the personal vault comes first. A deleted vault is
not erased: its folder is **moved** to `_v2\deleted\<id>-<date>` inside the
store, so a vault deleted by mistake is not lost at once. Whoever runs the
server may empty `_v2\deleted\` when sure. An
account made by 2.0.0-alpha.1 needs no change. `/health` now also lists
`"features": ["vaults"]`, so a client can tell whether a server has this.

Server **2.0.0-alpha.3** lets an account **share a vault** with other accounts
on the same server. It goes with the Windows 3.0.0-alpha.6 and Linux
1.0.0-alpha.6 test versions. Each member has a role:

- **owner**: everything, including adding and removing members, changing the
  vault's key, renaming or deleting it, and reading its log. A vault always
  keeps at least one owner.
- **editor**: reads and uploads.
- **reader**: reads only. The server refuses a reader's upload (**403**), so
  this does not depend on the app behaving.

The server never holds a key it could hand out. The owner's device wraps the
vault key to the new member's public key, and that wrapped key is all the
server stores for them. To remove a member, an owner's device makes a **new
vault key** and sends, in one call to `rotate`, the vault encrypted under it,
its name sealed again, and the new key wrapped to every member who stays.
The server checks that the keys are for exactly the members who stay, that
the vault file is this vault at the next key generation, and that it was
made against the revision the server holds. It then applies everything
together; if any check fails, nothing changes. The earlier revisions in
`history/` are deleted, because they are under the old key, which the removed
member still has. From then on the server refuses an upload that is still
under the old key (**409**), so a device that missed the change has to sync
first. A member can leave a vault on their own at any time.

The server keeps a log, one JSON line per event, only ever appended:

- `_v2/vaults/<id>/audit.log` for each vault: the vault was created, renamed
  or deleted, an upload (with its revision), a member was added, had their
  role changed or left, and the key was changed (with the new generation and
  who was removed). The vault's owners can read it with `GET
  /v2/vaults/<id>/log`.
- `_v2/logins.log` for the whole server: logins, accounts made, passwords
  changed, recoveries, devices added and removed (6.1.0) and what admins did; and `_v2/attempts.log` (5.4.0):
  failed logins and recoveries (with the status) and pauses. They are apart so
  that a flood of wrong tries cannot push the logins out. Nothing in the API
  reads them; read them on the server.

Each line has the time, the event, the account that did it and the address
it came from (in full, shortened or empty: see
[What the server logs](#what-the-server-logs)). The log holds **no vault content, no keys and no names**: the
server cannot read those, so it cannot write them down. It does not record
who viewed or copied an entry either; that happens on the device and the
server never learns of it. A log file that reaches 2 MB is renamed to
`<name>.1`, replacing the earlier one, and a new file is started. If a line
cannot be written (a full disk, say), the request it belongs to still
succeeds and the line is missing. A name with a space in it (`ann lee`) works
in paths when it is sent percent-encoded (`ann%20lee`). `/health` now lists
`"features": ["vaults", "sharing", "recovery"]`.

Server **2.0.0-alpha.5** keeps a **signature with every wrapped vault key**.
It goes with the Windows 3.0.0-alpha.8 and Linux 1.0.0-alpha.8 test versions,
which sync only the Personal vault with an older server.

- *Why.* The server stores each member's copy of a vault key but must never
  be able to choose one. Before this version a dishonest server (or someone
  who broke into it) could wrap a key of its own to a member's public key and
  call it a new key generation; the device would then upload the vault under
  that key, and the server could read it.
- *How.* The account that wraps a key signs it (Ed25519): which vault, which
  key generation, for whom, the wrapped key itself. `key_sig` travels with
  `wrapped_key` in `POST /v2/vaults`, in `PUT /v2/vaults/<id>/members/<user>`
  for a new member, and as `key_sigs` (one per member who stays) in `rotate`.
  `/v2/me` returns `key_sig` and `key_signer` with each vault.
- *Who checks.* The devices, not the server: it has no key to check with and
  needs none. A device takes a key only when it is signed by its own account
  or by someone it has reason to trust, and never one of an older generation.
- `key_signer` is always the account whose session sent the key, never a
  name from the request.
- A vault from an earlier version has unsigned keys. A device that already
  holds such a key signs it at its next sync (`PUT /v2/vaults/<id>/key-sig`),
  after which the account's other devices take it. A signature made by an
  owner is never replaced this way.
- `/health` lists `"signed-keys"`.

Server **2.0.0-alpha.4** lets an account be **recovered with its 12-word
phrase** when the master password is forgotten. It goes with the Windows
3.0.0-alpha.7 and Linux 1.0.0-alpha.7 test versions.

- The device asks `GET /v2/recovery/<user>` and gets the recovery copy: the
  account's keyset sealed under the phrase. It opens only with the phrase, so
  handing it to anyone is safe. For a name with no account the server returns
  a made-up copy (the same on every ask, the same shape and size), so the
  call does not say which names exist. What still can is under
  [Limits on trying](#limits-on-trying).
- The device opens the copy with the phrase and proves it by sending a
  **recovery proof**, a value derived from the account's own keys. The server
  keeps only a salted hash of it, as it does for the Login Key. A new phrase
  does not change the keys, so it does not change the proof.
- An account made by 2.0.0-alpha.4 sends the proof at sign-up. An older
  account sends it once, from a session, at its next sync
  (`PUT /v2/me/recovery-proof`); it cannot be replaced afterwards. Until then
  `can_recover` in `/v2/me` is false and a recovery answers **401**, as for a
  wrong proof (**409** up to 5.1.9, which told anyone that the account exists).
- From 6.0.0 the recovery is also **signed by the account's signing key**, for
  this server and for exactly what is stored; the proof alone is not enough.
- With the right proof, `POST /v2/recovery` stores the same keys under the new
  password (a new keyset and Login Key) and under a new phrase (a new
  recovery copy), and **ends every session of the account**. The old Login Key
  stops working. A wrong proof changes nothing.
- A new phrase can also be set from a session, without recovering
  (`PUT /v2/me/recovery`). The server checks only that it is a recovery copy.
- Wrong proofs are counted with wrong logins, so after too many of either
  kind both answer **429** ([Limits on trying](#limits-on-trying)). A
  successful login or recovery clears the count of its address.
- `_v2/logins.log` gets `account_recovered` and `recovery_phrase_changed`
  lines, `_v2/attempts.log` `recovery_failed` (with the status). They never hold the proof, the
  Login Key or the copy.

Everything v2 keeps is in `_v2/` inside the vault store (a 2.x name cannot
start with `_`), so backing up the store backs it up too: `accounts/`,
`devices/` (6.1.0), `sessions/` (stored hashed), `vaults/<id>/` (with its `members.json` and
`audit.log`), `logins.log`, `attempts.log` and `server.key` (for the made-up pre-login
answers).

## What it keeps

Inside `C:\ProgramData\SecretSpace Server\store`:

```
_v2\vaults\<id>\vault.enc      the current blob — encrypted
_v2\vaults\<id>\meta.json      revision, sha256, timestamp, key generation — not encrypted
_v2\vaults\<id>\history\*.enc  the last 20 revisions — encrypted
_v2\devices\<name>.json      the account's devices: times plain, names and types encrypted
_v2\...                        accounts, sessions, logs: see API v2
<name>\                       a vault of SecretSpace 2.x, no longer served
```

`vault.enc` and the history are the same AES-256-GCM files as on the devices;
the server never has the key. `meta.json` is plain: it reveals when the vault
last synced and roughly how large it is — never an entry.

History is server-side undo, in the same spirit as the client's archive. To
roll back: stop **SecretSpace Sync Server** in
Task Scheduler, copy the revision you want over `vault.enc`, delete
`meta.json` so the numbering restarts, and start the task again. Every client then sees a
revision it did not expect and re-merges, which is the safe outcome. A new
vault key deletes the history, as the old key would still open it.

## Backups

This server is not a backup. It holds one copy of a file your PCs also hold,
and it will happily store a vault you damaged. Keep
`C:\ProgramData\SecretSpace Server\store` in whatever backs up the rest of the
machine — the contents are encrypted, so a backup of it is no more sensitive
than the vault itself. The admin web page's **Backups** makes a copy of the
store on demand, in `C:\ProgramData\SecretSpace Server\backups` on the same
disk: copy those elsewhere too.

**Restoring an older backup forgets the removals made after it (6.1.0).** A
device that you removed since then can log in again with the password the
account had at the backup, and is not told to delete its copy. After restoring, look
at **My devices** in an app and remove it again; if it was lost or stolen,
change the master password as well.

## Limits on trying

Without a login, someone who reaches the port can ask for the start of a login
(`GET /v2/prelogin/...`), ask for a recovery copy, and try to log in, recover
an account or sign up. Three counts slow them down:

- **Per name and address (5.4.0):** 10 wrong logins or recoveries of one name
  from one address in 15 minutes make that address wait a minute before it
  can try that name again, also a name with no account. Before that the name
  itself was paused, so a stranger could keep its owner out.
- **Per name (5.4.0):** 100 wrong tries of one name from all addresses
  together, then 6 more a minute. Past that only the addresses the account has
  logged in from (the last 16, since the server started) are still heard.
- **Per address (5.1.10):** 300 failed logins, recoveries and sign-ups, then
  20 more a minute; and 120 questions about a name (the two `GET` calls), then
  12 more a minute. One-time numbers (`GET /v2/challenge`, 6.0.0) have a count
  of their own, just as large; one that was used for a right login does not
  count. So have the questions of a device whether it was removed (6.1.0);
  a login refused for that is not a wrong try. A try that is refused because of the first two counts
  costs a twentieth of one. Past that the answer is **429** "Too many attempts
  from this address. Wait a minute, then try again."

An IPv6 address counts by its /64 network. A pause is one line in
`_v2/attempts.log`, however many tries it refuses.

Logins that work, syncing and everything else with a session are never
counted, so a household or an office behind one address does not run into it.
The counts are in memory, for at most 10,000 of each, and a restart clears
them. `127.0.0.1` has no limit per address: behind a reverse proxy on this
machine everyone comes from it. **All devices behind one proxy also share the
first count**, so there someone's wrong tries can still make a name wait: let
the proxy limit addresses. The same goes for a stranger in your own network
behind the same router address.

**What this leaves.** Someone with very many addresses can keep a new device,
or one that has not logged in since the server started, from logging in to a
name they know. Devices that are logged in keep syncing. Guessing gains
nothing: at most about 8,700 tries a day for one name, of a 256-bit key.

The admin page has its own, stricter count (5 failed logins, per address and
per name). Its name count is for all addresses together.

**Connections (5.4.0).** 512 at a time to the sync port and 64 to the admin
page, of which 64 and 32 from one address; one more is closed at once. A client has 15
seconds for the TLS handshake and 15 for a request's headers. A body or an
answer may stop for 30 seconds at most and must move at 4 KB a second on
average, so the largest vault may take over half an hour. A connection
between requests is kept for 30 seconds. The calls without a login take 64 KB.

**What still says something about a name.** An account answers with its name as
it was made, because the apps need it. A made-up answer is in small letters or
starts with a capital, so an unusual spelling (`McDonald`) gives itself away.
So does an answer that changes over time, when an account is made or its
password is changed. A very old account that never had a new recovery phrase
since SecretSpace 3 has a copy in the old format. And whoever has the sign-up
code is told that a name is taken.

## What the server logs

Never a password, a key, a token, a vault's content or an entry's name. It
does write who connected, when and from where:

| Where | What | How long |
|---|---|---|
| `store\_v2\logins.log` | logins, accounts, recoveries, devices added and removed (the first 8 characters of their number), every change on the admin page: time, event, name, address | until the file reaches 2 MB twice, or the days you set |
| `store\_v2\attempts.log` | failed logins and recoveries, also on the admin page, and pauses (5.4.0; before, in `logins.log`) | the same |
| `store\_v2\vaults\<id>\audit.log` | per vault: uploads, members, key changes: time, event, name, address | the same |
| `logs\server.log` | every request: address, method, path (with user names), status; the page's requests; errors | a file over 5 MB is renamed to `server.log.1` when the server starts, replacing the earlier one |
| the admin page, *Log* | the last 50 requests, in memory | until a restart |

Two settings (5.1.10), on the admin page under **Log → What the logs keep**, or
with the setup:

```
"C:\Program Files\SecretSpace Server\SecretSpace-Server-Setup.exe" log                                (show it)
"C:\Program Files\SecretSpace Server\SecretSpace-Server-Setup.exe" log --addresses short --days 90    (change it, and restart)
```

or **What the logs keep** in the setup's menu. The settings are
`SECRETSPACE_LOG_ADDRESSES` and `SECRETSPACE_LOG_DAYS` in `sync.env`, and the
setup puts them in the server's task.

- **Addresses:** `full` (the default), `short` (IPv4 with a zero at the end,
  `192.168.1.0`; IPv6 only its /48 network) or `off`. It holds for every place
  in the table. The limits on trying and the admin page's logins still use the
  real address, in memory only.
- **Days:** audit log lines older than this are removed when the server starts
  and then once a day, from `audit.log`, `logins.log`, `attempts.log`, their `.1` files and the
  logs of deleted vaults. 0, the default, removes nothing. The most is 3650.

Changing either restarts the server. **Older lines are not rewritten:** an
address already in a log stays until its line goes. Backups of the store keep
the logs as they were when the backup was made. A value the server cannot read
is reported in its log, and the safer one is used: no addresses, no removal.

**`server.log` has no days.** The days above are for the audit logs only. To
empty `server.log`, stop **SecretSpace Sync Server** in Task Scheduler, delete
the file and start the task again. A reverse proxy and the firewall have logs
of their own as well.

## What it does not do

Only basic rate limiting ([Limits on trying](#limits-on-trying); the admin page
waits after 5), and no access logging beyond [the basics](#what-the-server-logs).
No push notification: the client syncs when you press the button.

## Building it yourself

You need Python 3, PyInstaller and Inno Setup 6. From this folder:

```
py builder\build.py                      check, then build
py builder\build.py --install-missing    install what is missing first
```

It checks each prerequisite, offers pip and winget for what is missing, and
writes `SecretSpace-Server-Installer.exe` here. The version comes from
`server/version.py`. Set `SECRETSPACE_BUILD_PYTHON` to a `python.exe` to
build with that Python only.

The installer shows a page about the GPL before installing and puts the
licence beside the program as `LICENSE.txt`. Its pictures are drawn by
`installer/make_wizard_images.py` (Pillow) from the logo and font in
`installer/art/`; run it again after either changes, and commit the
pictures.

### How releases are built

The installer on the [Releases](https://github.com/usermaneGermane/SecretSpace-Server-Windows/releases)
page is built by GitHub Actions ([`build.yml`](.github/workflows/build.yml)),
not on anyone's PC: a clean Windows runner checks out the tagged commit and
runs `builder\build.py`, the same script as above. The same run then installs
that installer silently, checks the server answers on `/health`,
uninstalls it, and checks the vaults folder is still there. Every pull
request and every push to `main` builds and checks the installer the same way
and keeps it as a workflow artifact; nothing is released.

A release is made by GitHub too, when a new version is merged:

1. In the pull request, bump `server/version.py`, add the version to
   `CHANGELOG.md` and write the release's text in
   `release-notes/<version>.md` (see
   [`release-notes/README.md`](release-notes/README.md)).
2. Merge it.
3. GitHub tags that commit of `main` `v<version>` and starts the release
   ([`auto-tag.yml`](.github/workflows/auto-tag.yml)). It never moves a tag,
   and never tags a version older than the newest one. Pushing the tag by
   hand works too.

The tag's run checks that the tag is `version.py`'s version, that the notes
exist, that the commit is on `main` and that its tests on `main` passed
(it waits up to 40 minutes for them), and that the installer and the two
programs carry the version. It makes a draft release with the installer and
`SHA256SUMS.txt`, downloads them again and checks them, and only then
publishes it with the notes as **Latest** (a pre-release version,
`5.2.0-alpha.1`, is published as a pre-release instead). From then on the
admin page's *Update* installs it. If any check fails, the release stays a
draft. A published release is never changed: running the workflow again on
its tag fails and leaves it as it is.

**The HTTPS connection itself** uses the hybrid post-quantum key exchange
X25519MLKEM768 whenever the server's OpenSSL is 3.5 or newer and the app
offers it. That covers Ubuntu 26.04, the Windows server (which bundles OpenSSL
3.5), the Windows app and iOS 26. The server does not have to be set up for
this. With an older OpenSSL on either end (Ubuntu 22.04 / 24.04 apps, some
Android phones) the exchange is classic. The vault data is post-quantum
protected either way, because it is encrypted on the device before it
travels.

### The admin API is gone (5.1.0)

`/v2/admin/...` — the API of the 5.0 apps' *Server admin* window — answers
**410** with `Server admin moved to the web page: https://<server>/admin`,
logged in or not. `/health` keeps `"admin"` among its features so that
those apps still ask and show that answer, and adds `"admin-web"`.

From 5.1.6 `/health` also says the page's port: `"admin_port": 443` (a
number; `0` when the page is off or could not start). The apps build their
*Open server admin page* link from it — `https://<server>/admin` for 443,
`https://<server>:<port>/admin` for another port — and assume 443 when a
server older than 5.1.6 leaves the field out. The
account-based admin list (`_v2\admins.json`) is no longer read; web admins
are in `_v2\admin_web.json` (see
[Server admin web page](#server-admin-web-page-510)).

<!-- compatibility:start (the same text in all five repositories; tests/test_compatibility.py checks it) -->
## Compatibility

**From 5.0 every SecretSpace app and server has the same version number:**
6.x works with 6.x, and 5.x with 5.x. Before 5.0 the apps and the servers each had
their own numbers, and they did not line up: Windows 4.5 and Linux 2.4 are
the same app. Versions in one row belong together, and each needs a server
of the version shown **or newer**, for Windows or Linux alike.

| Windows app | Linux app | Server | Worth knowing |
|---|---|---|---|
| 6.0 and newer | 6.0 and newer | 6.0.0 | **a login is good for one server only**: every device and the server on 6.0 |
| 5.0 – 5.4 | 5.0 – 5.4 | up to 5.4.0 | post-quantum only; needs a 5.x server. Server 6.0 no longer serves it |
| 4.6 – 4.17 | 2.5 – 2.15 | 2.1.0 | keeps what a newer version added to your vaults, even if it does not know it |
| 4.5 | 2.4 | 2.1.0 | the web address: update every device before you use it |
| 4.4 | 2.3 | 2.1.0 | |
| 4.3 | – | 2.1.0 | no Linux release |
| 4.0 – 4.2 | 2.0 – 2.2 | 2.1.0 | the current account format |
| 3.x | 1.x | 2.0.0 | the format before it; newer servers keep serving it |
| 2.x | 0.x | up to 5.1.8 | one vault file per user; finished. Server 5.1.9 and newer no longer syncs it |

Before 5.0 the Android app had its own numbers too. It uses the same
accounts as the Windows and Linux apps, side by side with them:

| Android app | Server | Worth knowing |
|---|---|---|
| 6.0 and newer | 6.0.0 | a login is good for one server only, like every 6.0 app |
| 5.0 – 5.4 | 5.0.0 up to 5.4.0 | post-quantum only, like every 5.x app |
| 0.13 – 1.3 | 2.1.0 | a removed member's copy is deleted right after unlock (from 0.13.3; before, at the next Sync) |
| 0.1 – 0.12 | 2.1.0 | a removed member's copy stays, marked; from 0.3 an account can also live on the phone only |

- **Update the server first**, then the apps.
- **SecretSpace 6.0 needs 6.0 everywhere.** Server 6.0.0 refuses apps older
  than 6.0, and 6.0 apps need server 6.0.0. An app that is not updated yet
  says so and does not sync; its vaults open as always and nothing is lost.
  Accounts move to the new login by themselves at the first sync. Make a
  backup of the server before the update: a 5.x server must not run on a store
  that 6.0 has used. Behind a reverse proxy the server's admin enters the
  address the apps use, once.
- **Android opens accounts in the current format only** (Windows 4.x /
  Linux 2.x). An account still from 3.x / 1.x is refused until a PC
  converts it. Like 4.7 / 2.6, it tells the server what it is, and it opens
  a vault that needs a newer app **read-only**. 1.0 is its first stable
  version.
- **A removed member's copy is deleted** only by Windows 4.13, Linux 2.11 and
  Android 0.13 or newer. An older device keeps its last copy. From Windows
  4.14.1, Linux 2.12.1 and Android 0.13.3 it goes right after unlock, every
  time; before that, at the next Sync.
- **Every device of an account on 4.x / 2.x, or none.** Once one device has
  converted an account to the current format, 3.x / 1.x devices cannot sync
  it. A shared vault stays in the old format until every member's account
  is converted.
- **Before 4.6 / 2.5 an app drops entry fields it does not know** when it
  saves, and that then syncs to your other devices. Devices on different
  versions below that are fine as long as you do not use what only the newer
  one has (the web address of 4.5 / 2.4).
- **From 4.7 / 2.6 the versions are checked by themselves.** The app tells
  the server what it is, and the server (2.3.0 for Windows, 2.4.0 for Linux)
  can say that an app is too old. A vault can say which version it needs: an
  older app that knows the check opens it **read-only** instead of damaging
  it. Nothing asks for that yet. Older servers and apps work as before.
- **Server admin is a web page on the server from 5.1.0:**
  https://<server>/admin, on port 443 and from the local network only,
  with web admins set by `secretspace-setup admin password NAME`. The app
  window (Windows 4.14 - 5.0, Linux 2.12 - 5.0) is gone; on a 5.1 server it
  says where the page is. The 5.1 apps only link to the page. Server 5.1
  serves every 5.0 app; Android and iPhone are 5.1 from 5.1.1.
- **HTTPS with one command** needs server 2.2.1, and apps 4.0.1 / 2.0.1 to
  keep their sync state when the address changes.
- **SecretSpace 5.0 is post-quantum only.** Server 5.0.0 refuses apps older
  than 5.0 (they say so and change nothing), and 5.0 apps need server 5.0.0.
  Update the server and every device together. Each device can go straight
  to 5.0 from any 4.x / 2.x / Android / iPhone version: it publishes the
  account's post-quantum keys, adds the signatures and seals, and an owner's
  device gives every vault still protected the classic way a new key by
  itself. Accounts must have post-quantum keys to receive a shared vault.
  The iPhone app needs iOS 26 for every vault except the personal one.
- **Post-quantum protection** (before 5.0) needed server 2.6.0 (Linux) / 2.5.0 (Windows)
  and Windows 4.15, Linux 2.13, Android 1.1 or iPhone 0.2.1 (iOS 26). Turn
  it on only when every device of the account has an app that has it: an
  older app cannot open a vault key wrapped post-quantum. Older servers keep
  working; the switch then stays off. Post-quantum signatures on vault keys
  need server 2.7.0 (Linux) / 2.6.0 (Windows) and Windows 4.16; an app
  without them still accepts the key by its classic signature.
<!-- compatibility:end -->

## Versions

The Windows server has its own version, in `server/version.py`, and each
release is tagged `v<version>`. It started at 1.0.0 when the repositories
were split; an installed server from before then says 2.2.0 under Settings →
Apps, and the 1.0.0 installer upgrades it just the same. Up to 2.6.0 the
version was separate from the apps' and from the Linux server's; from 5.0.0
on, all six SecretSpace apps (both clients, both servers, Android and
iPhone) share one version number.

## Project layout

```
SecretSpace-Server-Windows/
├── builder/                     build.py: checks, then builds the installer
├── installer/
│   ├── SecretSpace-Server.iss   the Inno Setup script
│   ├── licence-notice.txt       the licence page
│   └── make_wizard_images.py    draws wizard-*.bmp from art/
└── server/
    ├── secretspace_server.py        the server (standard library only)
    ├── secretspace_setup.py         network, port, token, the task, the firewall rule
    ├── secretspace_server_exe.py    → SecretSpace-Server.exe
    ├── secretspace_server_setup_exe.py → SecretSpace-Server-Setup.exe
    ├── SecretSpace-Server.spec      the PyInstaller build of both programs
    ├── version.py               the version
    └── build_version.py         the exes' version resource
```

## Development

```
pip install -r requirements-dev.txt      # pytest and cryptography, for the tests only
python -m pytest -q
```

The tests never touch the real `C:\ProgramData`, Task Scheduler or the
firewall: they point `--config-dir` at a temporary folder and fake
PowerShell. GitHub Actions runs them on Windows with Python 3.12 and 3.13
for every pull request and every push to `main`.

`tests/test_server_http.py` talks to a real server on a free port of
127.0.0.1, with no client involved: the sign-up token, which paths exist, If-Match
(including two pushes racing for one revision), malformed and oversized
bodies, the history limit and the access log. It is the same file in
SecretSpace-Server-Linux.

The server itself needs no package. `cryptography` is what the tests sign with
(`tests/signed_login.py`), so that the server's own signature check is held
against another one. `tests/login-vectors.json` is the same file in every
SecretSpace repository that logs in; `python tests/make_login_vectors.py`
writes it. The same goes for `tests/device-vectors.json` and
`tests/make_device_vectors.py`.

`server/secretspace_server.py` and `server/secretspace_setup.py` are the same files
as in SecretSpace-Server-Linux — `secretspace_setup.py` holds the setup for both
systems. Make a change to either in both repositories, so the two servers
never drift apart. SecretSpace-Client-Windows and SecretSpace-Client-Linux each keep
a copy of `secretspace_server.py` for their end-to-end sync tests; refresh
those too.

## Formerly PassMan

**Formerly PassMan.** The project was renamed to SecretSpace in November
2026, because another password manager already uses the name PassMan. Since
2.1.0 everything a server is made of carries the new name too: its two
programs, its task and firewall rule, its data folder and its settings.
Installing 2.1.0 over an older server moves all of that by itself and
changes neither the port, the token nor the vaults: see
[Upgrading a server from before 2.1.0](#upgrading-a-server-from-before-210).

## License

Free software under the **GNU General Public License v3.0 only**
(GPL-3.0-only) — see [LICENSE](LICENSE). You may use, run, study, change and
share it; if you distribute a changed version, it must stay under the same
licence, with its source.

The other SecretSpace repositories (the Windows and Linux clients and sync servers)
are free software under the same licence.

Security issues: please report them privately, see [SECURITY.md](SECURITY.md).
