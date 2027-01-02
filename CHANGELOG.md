# Changelog

Every released version of SecretSpace-Server-Windows, newest first. Built from the [GitHub releases](https://github.com/usermaneGermane/SecretSpace-Server-Windows/releases). Download, install and checksum notes are left out: they are on each release page. Pre-releases (test versions) are marked.

## [6.1.0](https://github.com/usermaneGermane/SecretSpace-Server-Windows/releases/tag/v6.1.0) - 2027-01-02

### New in 6.1.0: My devices

**See which devices use your account, and remove one you lost.** The list is in the apps from 6.1.0 on, under *Settings*. This is the server's part of it: update the server first.

- **Removing a device works at once.** The server refuses it from that moment, also when it was in the middle of a sync. The next time it reaches the server it deletes the account and its vaults from itself.
- **Nobody else can do that to a device, not even the server.** The order to delete is signed by the account's own key, which only its devices have, and the device checks it.
- **What the server learns:** how many devices an account has, and when each was added, last logged in, last synced and was removed. Names and types are encrypted; only your apps can read them.
- **A device that stays offline keeps its encrypted copy**, and removing does not stop somebody who has your master password and your Secret Key. If a device was stolen, change the master password too.
- **Restoring an older backup forgets the removals made after it.** Remove those devices again after a restore.

For developers: `POST /v2/login` takes an optional `device`; a removed one gets **410** with `removed`. New: `POST /v2/device-status` and `/v2/device-removed` (without a login), `GET /v2/me/devices`, `PUT` and `DELETE /v2/me/device`, `PUT /v2/me/devices/<device>/name` and `POST /v2/me/devices/<device>/remove`. `/health` lists `devices`; `min_client` stays 6.0.0. Everything is under *My devices* in the README; `tests/device-vectors.json` has examples.

*Works with:* Apps 6.0.0 and newer (Windows, Linux, Android, iPhone). Update the server first.

## [6.0.0](https://github.com/usermaneGermane/SecretSpace-Server-Windows/releases/tag/v6.0.0) - 2026-12-30

### New in 6.0.0: a login for one server only

**Update the server and every device.** Server 6.0 works only with apps 6.0 or newer, and those need server 6.0. An app that is not updated yet says so and does not sync; its vaults open as always, and nothing is lost.

- **A login is now good for one server only.** The app signs which server it is connected to, and the server checks that before it lets anyone in. What an app sends to one server is of no use at another.
- **A new master password and a recovery are signed too**, by the account's own key, which only its devices have.
- **Accounts move by themselves.** At the first sync with a 6.0 app the account hands in what the new login needs. Nobody has to type or choose anything.
- **Behind a reverse proxy, one new setting.** The server cannot see the proxy's certificate, so its admin enters the address the apps use: **Addresses behind a reverse proxy** in the setup's menu (or `SecretSpace-Server-Setup.exe public-urls https://pass.example.com`). The admin page shows it under *Network and HTTPS*. Without a proxy there is nothing to set.
- **Use https.** On a plain `http://` address there is no certificate to sign, so this protection works there only when the server's admin entered its address (`public-urls`).

For developers: `GET /v2/challenge` and `PUT /v2/me/login-key` are new. `POST /v2/login`, `PUT /v2/me/keyset` and `POST /v2/recovery` take `nonce`, `certificate`, `origin` and `signature`; the last two, and `POST /v2/accounts`, take `login_public`, and `POST /v2/accounts` needs `signing_key`. New answers: **412** (one-time number too old or used) and **421** (the server does not know the address). `/health` lists `login-sig`; `min_client` is 6.0.0. The setting is `SECRETSPACE_PUBLIC_URLS`. Everything is under *Logging in* in the README; `tests/login-vectors.json` has examples.

*Works with:* Apps 6.0.0 and newer (Windows, Linux, Android, iPhone). Update the server first, then every device.

## [5.4.0](https://github.com/usermaneGermane/SecretSpace-Server-Windows/releases/tag/v5.4.0) - 2026-12-28

### New in 5.4.0: a security release

- **A stranger can no longer keep you out of your account.** Wrong passwords are counted per name and address, with a slower limit for one name from all addresses together. Until now ten wrong tries by anyone paused the name for everyone.
- **Rights are checked again when a change is made.** Someone could open a request while they were an owner, wait to be removed, and then finish it: come back as an owner, put an old copy over the vault, or set the account's password after its session had ended. A change made for an earlier key of the vault is refused as well (**409**; the app syncs again).
- **Idle and slow connections are ended, and their number is limited**, in total and per address, on the sync port and on the admin page. The admin page's networks are checked before HTTPS: a connection from outside is closed, where it got a 403 page.
- **Admin logins:** a try counts before the password is checked, so many at the same time get no more guesses than one after another. Few password checks run at once, so they cannot fill the memory.
- **The login history survives a flood.** Failed tries and pauses go to a log of their own, `attempts.log`; a pause is one line.
- **Names and log lines:** a name cannot end in a line break; control characters in a request are written as `\x..` in the log.
- **`C:\ProgramData\SecretSpace Server` belongs to the administrators.** Every user of the PC could add files to it: a login nobody made, a web admin nobody added. The setup now gives the folder and all in it an owner and rights of their own, at every install and upgrade, and does not use what another user put there. **Other users can no longer read it either**, the server log included. What was found is in `logs\setup.log`. An update from the admin page is downloaded into a new, protected folder each time.

For developers: `recovery_sig` is a new optional field beside `recovery` (sign-up, `PUT /v2/me/recovery`, `POST /v2/recovery`), returned by `/v2/me`. The calls without a login answer **413** above 64 KB.

*Works with:* Every 5.x app (Windows, Linux, Android, iPhone), as before. Nothing to do on the devices.

## [5.1.10](https://github.com/usermaneGermane/SecretSpace-Server-Windows/releases/tag/v5.1.10) - 2026-12-24

### New in 5.1.10: what the logs keep, and who can ask

No action is needed on the server or the devices; the log settings are there when you want them.

- **You choose what the logs keep**, on the admin page (*Log* → *What the logs keep*) or with *What the logs keep* in the setup's menu. The addresses devices connect from can be written in full (as until now), shortened to their network, or not at all. Audit log lines can be removed after a number of days. **By default nothing changes.** Older lines are not rewritten. The days do not apply to `server.log`, which is renamed at 5 MB as before.
- **A stranger learns less about account names.** Someone who only reaches the server could tell a real account from a made-up answer by the order of its fields, by the time a wrong login took, by a different message for an account that cannot be recovered yet, and by how the name was spelled. These answers are now alike. What is left is in the README, under *Limits on trying*.
- **One address can only try so often**, as well as one name: failed logins, recoveries and sign-ups, and questions about names. A device that syncs is never counted, so a household or an office behind one address does not notice it.

For developers: `POST /v2/recovery` for an account with no proof stored answers **401**, as for a wrong proof (it was **409**). The calls without a login can answer **429** for an address. The settings are `SECRETSPACE_LOG_ADDRESSES` and `SECRETSPACE_LOG_DAYS`.

*Works with:* Every 5.x app (Windows, Linux, Android, iPhone), as before. Nothing to do on the devices.

## [5.1.9](https://github.com/usermaneGermane/SecretSpace-Server-Windows/releases/tag/v5.1.9) - 2026-12-24

### New in 5.1.9: the old 2.x sync is gone

Only people who still use a SecretSpace **2.x** app are affected.

- **SecretSpace 2.x apps can no longer sync with this server** (Windows 2.x, Linux 0.x: one vault per user, one token shared by everyone). They get a message that says so. 2.x was replaced by accounts in SecretSpace 3 and is no longer developed.
- **Why:** with that one token anyone could read, overwrite or probe every 2.x vault on the server, encrypted as they were. No current app uses it.
- **Nothing is deleted.** Old 2.x vaults stay in `C:\ProgramData\SecretSpace Server\store\<name>\` on the server, with their history, and in the server's backups. The vaults in the apps are not touched.
- **The token stays, as the sign-up code** for new accounts, until an admin makes another code or closes sign-up on the admin page. The setup, the admin page and the README now call it that, and say so when it opens nothing. Devices that already sync never need it.

For developers: `/vault/...` answers **410** to every request alike, and `/health` says `"api": [2]`. Releases are now made by GitHub when a version bump is merged.

*Works with:* Every 5.x app (Windows, Linux, Android, iPhone), as before. Nothing to do on the devices.

## [5.1.8](https://github.com/usermaneGermane/SecretSpace-Server-Windows/releases/tag/v5.1.8) - 2026-12-17

### New in 5.1.8: the admin page redesigned

The web admin page has a new layout, chosen from mockups. Look and wording only: every page, form, password confirmation and security check works as before.

- **Status** opens with one health panel: *Everything is running*, or the first real problem as its title (HTTPS off or the certificate running out, no recent backup, the disk nearly full, a newer version). Then the server's facts in plain words and counts that link to their pages. Update and restart fold into one section.
- **Times and sizes in words** ("Today 15:25", "3 Dec", KB and MB); the exact value is in each time's tooltip.
- **Accounts** and **Vaults** show a badge only for an exception (*Disabled*, *Not post-quantum yet*), and keep Disable, Delete and Remove a member in a menu on each row. Vaults show the label in bold, the short id, the owner and who it is shared with, and can be searched.
- **Log**: one filter switch and a search, events grouped by day with the name in bold, only failures marked. The raw web requests fold away under *Technical*.
- **Sign-up, Web admins, Backups, Network and HTTPS**: clearer cards; allowed networks are shown as chips (the one your own address is in cannot be removed).
- On a phone, a compact top bar with a folding menu.

*Works with:* Every 5.x app (Windows, Linux, Android, iPhone).

## [5.1.7](https://github.com/usermaneGermane/SecretSpace-Server-Windows/releases/tag/v5.1.7) - 2026-12-11

SecretSpace Sync Server for Windows **5.1.7**: a whole sync over one connection.

### New
- **Keep-alive on the sync API (HTTP/1.1):** the 5.1.4 Windows and Linux apps do a whole sync over one secure connection instead of opening a new one for every request, so syncing is quicker, most of all over slower links. Idle connections close after 30 s, and at most 64 are kept open at once.
- Apps that open one connection per request (every 5.0 and 5.1 app, Android, iPhone) work exactly as before.

*Works with:* Every 5.0 and 5.1 app (Windows, Linux, Android, iPhone).

## [5.1.6](https://github.com/usermaneGermane/SecretSpace-Server-Windows/releases/tag/v5.1.6) - 2026-12-10

SecretSpace Sync Server for Windows **5.1.6**: edit who may open the admin page, and the firewall follows.

### New
- **Allowed networks…** on the admin page's *Network & HTTPS* tab: change which networks may open the admin page (up to 16, e.g. `10.10.10.0/24,192.168.0.0/24`). It asks for your password again, refuses a list that would lock you out (your own address must be in it) or that lets in every address, and restarts the server: log in again in a minute.
- The Windows Firewall rule for the admin page follows the new list (as it already did for setup's port and networks changes).
- **The apps learn the admin page's port:** `/health` now says `admin_port` (0 when the page is off), so *Open server admin page* in the 5.1.2 apps uses the right port.

*Works with:* Every 5.0 and 5.1 app (Windows, Linux, Android, iPhone).

## [5.1.5](https://github.com/usermaneGermane/SecretSpace-Server-Windows/releases/tag/v5.1.5) - 2026-12-09

SecretSpace Sync Server for Windows **5.1.5**: your own labels for vaults.

### New
- **Vault labels** on the admin page's Vaults tab. A vault's name is encrypted, so the server can't show it. Instead, *Label…* on a vault's card lets you name it yourself (e.g. "Family"); the label becomes the card's heading, with the short id under it.
- The label is stored only on the server and seen only on the admin page; it is never sent to anyone's apps. Leave it empty to remove it. A deleted vault's label goes with it.
- To tell which vault is which: the apps (Windows and Linux 5.1.1) show each vault's short id, e.g. `4c7f7ed9`, in *Vaults*, the same id the admin page lists.

*Works with:* Every 5.0 and 5.1 app (Windows, Linux, Android, iPhone).

## [5.1.4](https://github.com/usermaneGermane/SecretSpace-Server-Windows/releases/tag/v5.1.4) - 2026-12-09

SecretSpace Sync Server for Windows **5.1.4**: every admin tab redesigned.

### Changed
Every tab of the admin web page is redesigned, in the same look as Status:
- **Log in:** a cleaner card with the server's name and address; the session note under it is gone.
- **Accounts:** a list with each account's vaults, size, last login and state, and a search box. Delete opens a confirmation under the row.
- **Vaults:** a card per vault with its members and roles, size, key and last change.
- **Sign-up:** the code shown large, with a Copy button; the server token stays behind your password.
- **Web admins:** the list next to the form to add one or change a password. The last admin cannot be removed.
- **Log:** filters (Everything, Logins, Failed, Admin actions) and a search; each event on one line with a coloured dot.
- **Network & HTTPS:** the ports, the certificate with its time left, and the allowed networks as chips.
- **Backups:** last backup, number kept and space used, then the list.

Every action works as before, also without JavaScript, and asks for your password again where it did.

*Works with:* Every 5.0 and 5.1 app (Windows, Linux, Android, iPhone).

## [5.1.3](https://github.com/usermaneGermane/SecretSpace-Server-Windows/releases/tag/v5.1.3) - 2026-12-09

SecretSpace Sync Server for Windows **5.1.3**: the admin page with the menu on the left.

### Changed
- **The admin web page has its menu on the left**, grouped into Overview (Status, Log), People (Accounts, Sign-up, Web admins), Data (Vaults, Backups) and System (Network & HTTPS). A small card at the top shows the server's address, that it is running, and its version; the current page is marked in green.
- **Status opens with four tiles**: accounts, vaults, free disk space and how long the HTTPS certificate is still valid (red when 30 days or less are left), then the server's details and Update and restart side by side.
- **More room everywhere**: roomier cards and tables. On a phone the menu sits on top and the tiles go two per row.
- Nothing else changed: the same pages, actions and security.

*Works with:* Every 5.0 and 5.1 app (Windows, Linux, Android, iPhone).

## [5.1.2](https://github.com/usermaneGermane/SecretSpace-Server-Windows/releases/tag/v5.1.2) - 2026-12-08

SecretSpace Sync Server for Windows **5.1.2**: the admin page in the app's look.

### Changed
- **The admin web page now looks like the SecretSpace app** in its dark look: the same near-black background, cards, green buttons and red warnings, and the app's typeface (Manrope), served by the server itself, so the page still loads nothing from the internet. Every text colour meets the WCAG AA contrast level.
- Each page has one green button for its main action; deleting is red. Nothing else changed: the same pages, actions and security.

*Works with:* Every 5.0 and 5.1 app (Windows, Linux, Android, iPhone).

## [5.1.1](https://github.com/usermaneGermane/SecretSpace-Server-Windows/releases/tag/v5.1.1) - 2026-12-07

SecretSpace Sync Server for Windows **5.1.1**: the admin page login works.

### Fixed
- **The admin web page refused to log in**, with "Refused: this request did not come from the admin page (Origin)". The page told the browser to hide where its own forms came from, so the server's check against forged requests refused every form, the login too. The page now lets its own forms say where they come from; other sites still learn nothing, and the check itself is unchanged.

*Works with:* Every 5.0 and 5.1 app (Windows, Linux, Android, iPhone).

## [5.1.0](https://github.com/usermaneGermane/SecretSpace-Server-Windows/releases/tag/v5.1.0) - 2026-12-07

SecretSpace Sync Server for Windows **5.1.0**: the admin web page.

### New in 5.1: the server admin is a web page on the server

The Server admin window in the Windows and Linux apps is gone. The server now has its own admin web page, for every server, not only for companies:

- **Open it at `https://<your server>/admin`** (port 443, the server's own certificate), from your local network only.
- **Sign in with a web admin** set on the server: `sudo secretspace-setup admin password NAME` (Windows: `SecretSpace-Server-Setup.exe admin password NAME`). The command-line administration stays as it was.
- **It manages:**
  - status, with an update check;
  - accounts: disable, enable, delete;
  - vaults: owners, members and sizes; remove a member or delete a vault (the server cannot read names or contents);
  - sign-up code and token;
  - web admins;
  - the log, with CSV download;
  - network and HTTPS: ports, firewall, a new certificate;
  - backups and updates.
- **Security:**
  - short sessions, with protection against forged requests;
  - a login rate limit;
  - the password asked again for sensitive actions;
  - every action written to the audit log.

  Tasks that need full system rights (ports, firewall, certificate, updates) go through a small helper that does only a fixed list of actions.

*Works with:* Every 5.0 app (Windows, Linux, Android, iPhone). The 5.0 apps' admin window now says where the page is.

## [5.0.0](https://github.com/usermaneGermane/SecretSpace-Server-Windows/releases/tag/v5.0.0) - 2026-12-06

SecretSpace Sync Server for Windows **5.0.0**: post-quantum only.

**SecretSpace 5.0 is post-quantum only**, and every SecretSpace app and server now has the same version number: the same 5.x works together.

- **Always on:** no switch any more. Each account's post-quantum keys (ML-KEM-768, ML-DSA-65) are published at the first sync.
- **Only post-quantum from now on:** vault keys are wrapped with X25519 + ML-KEM-768 and signed with Ed25519 + ML-DSA-65; every batch of change-log lines gets an ML-DSA-65 seal.
- **Old vaults upgrade by themselves:** an owner's device gives every vault still protected the classic way a new key at sync, once every member is on 5.0.
- **New fingerprint:** it now covers the post-quantum keys too, so the number you compare has changed. People you already checked stay checked; compare once more when you can.
- **Sharing** needs the other account to be on 5.0 (it must have post-quantum keys).
- **Activity** marks each line *post-quantum*, *not sealed yet* or *classic*.

**Update everything together:** server 5.0.0 refuses apps older than 5.0 (they say so and change nothing), and 5.0 apps need server 5.0.0. Update the server first, then every device. Each device can go straight to 5.0 from the version it has now.
### Server changes
- Apps older than 5.0 (Windows, Linux, Android and iPhone) are refused with an update message.
- Only post-quantum wrapped vault keys are accepted, each with its ML-DSA-65 signature; copies already stored the classic way are still served until their vault gets a new key.
- New accounts must bring their post-quantum keys; a vault cannot be shared with an account that has none.
- `/health` reports 5.0.0 and the feature `pq-only`.

## [2.6.0](https://github.com/usermaneGermane/SecretSpace-Server-Windows/releases/tag/v2.6.0) - 2026-12-05

SecretSpace Sync Server for Windows **2.6.0**: post-quantum signatures on vault keys (step 2a).

### What's new
- **Keeps a post-quantum signature next to each vault key's signature** (`key_sig_pq`, ML-DSA-65), at vault create, add member, *Change key* and re-signing. The apps make and check it; the server only stores it.
- **Adds it later** (`POST /v2/vaults/{id}/key-sig-pq`): the account that signed a key can add its post-quantum signature afterwards, once. That account also sees the copies it signed in the members list, so its device can do this during a normal sync.
- Replacing a key or its signature clears an old post-quantum signature, so no mismatched one is left behind.
- `/health` lists the feature `pq2`.

*Works with:* The same apps as before. Post-quantum signatures need Windows 4.16 (Linux, Android and iPhone follow); older apps keep accepting keys by their classic signature. Update the server before the apps. No change to the stored vaults, token or certificate. [Compatibility](https://github.com/usermaneGermane/SecretSpace-Server-Windows#compatibility)

## [2.5.0](https://github.com/usermaneGermane/SecretSpace-Server-Windows/releases/tag/v2.5.0) - 2026-12-05

SecretSpace Sync Server for Windows **2.5.0**: post-quantum keys (step 1).

### What's new
- **Keeps each account's post-quantum public keys** (ML-KEM-768 and ML-DSA-65), with the two signatures that vouch for them (`PUT /v2/me/pq-keys`). They are set once and can never be replaced, like the signing key. The apps check the signatures; the server only stores them.
- **Accepts post-quantum wrapped vault keys**: a vault key wrapped with X25519 + ML-KEM-768 together (1181 bytes) as well as the classic one, when a vault is made, shared or given a new key.
- **The members list says how each member's copy is wrapped** ("pq" or "classic"), so the apps can show it and offer *Upgrade to post-quantum*.
- `/health` lists the feature `pq1`.

The server never sees a key in the clear and does no post-quantum maths itself.

*Works with:* The same apps as before: Windows 4.0 / Linux 2.0 or newer, Android 0.1 or newer. Post-quantum protection needs Windows 4.15 (Linux, Android and iPhone follow). Update the server before the apps. No change to the stored vaults, token or certificate. [Compatibility](https://github.com/usermaneGermane/SecretSpace-Server-Windows#compatibility)

## [2.4.0](https://github.com/usermaneGermane/SecretSpace-Server-Windows/releases/tag/v2.4.0) - 2026-11-29

SecretSpace Sync Server for Windows **2.4.0**: the server admin window.

### What's new
- **An admin API for the app's new Server admin window** (Windows 4.14 / Linux 2.12): the server's status (version, uptime, disk, HTTPS certificate and its expiry), the accounts (list, disable, enable, delete), the sign-up code (show, make a new one, turn sign-up off) and the log (logins, failed logins, admin actions, recent requests).
- **Off until you turn it on.** An account becomes a server admin only on the server itself: `SecretSpace-Server-Setup.exe admin add NAME`, or *Server admins* in its menu (also `remove`, `list`). No restart needed. Nobody can make themselves an admin over the network.
- The admin logs in as their own SecretSpace account, and gets nothing of what is in a vault: the server cannot read that.
- **A sign-up code of its own.** Once an admin sets one in the window, new accounts need that code and no longer the token; turning sign-up off refuses every new account. Until then the token is the sign-up code, as before. 2.x vault sync keeps using the token.
- Deleting an account is refused while it is the only owner of a shared vault that has other members; the deleted account is kept in `_v2/deleted`, as deleted vaults are.

*Works with:* The same apps as before: Windows 4.0 / Linux 2.0 or newer, Android 0.1 or newer. The admin window needs Windows 4.14 / Linux 2.12. Update the server before the apps. No change to the stored vaults, token or certificate. [Compatibility](https://github.com/usermaneGermane/SecretSpace-Server-Windows#compatibility)

## [2.3.0](https://github.com/usermaneGermane/SecretSpace-Server-Windows/releases/tag/v2.3.0) - 2026-11-25

SecretSpace Sync Server for Windows **2.3.0**: the app and the server check each other's versions.

### What's new
- **The server says its version** (`/health`), and Settings → Sync in the app shows it from Windows 4.7 / Linux 2.6.
- **It can say that an app is too old.** An app that reports a version below the minimum (now Windows 4.0.0 / Linux 2.0.0) gets a plain answer (`426`) instead of failing half-way. Apps that report no version (before Windows 4.7 / Linux 2.6) are served as before.

*Works with:* The same apps as before: Windows 4.0 / Linux 2.0 or newer. Update the server before the apps. No change to the stored vaults, token or certificate. [Compatibility](https://github.com/usermaneGermane/SecretSpace-Server-Windows#compatibility)

## [2.2.2](https://github.com/usermaneGermane/SecretSpace-Server-Windows/releases/tag/v2.2.2) - 2026-11-16

SecretSpace Sync Server for Windows **2.2.2**: the installer, built in the open.

### What's new
- **Built by GitHub Actions.** This installer was built from the tagged commit on a clean Windows machine by the repository's `build` workflow, not on a PC. The same run installed it, checked that the server answers, uninstalled it, and checked that your vaults folder stays. The log is public under *Actions*.
- **The installer shows the licence:** a page that says what the GPL allows (nothing to accept), and `LICENSE.txt` is installed beside the program.
- **New installer pictures**, sharp at 100%, 150% and 200% display scaling.
- No change to the server itself, its settings or the vault format.

## [2.2.1](https://github.com/usermaneGermane/SecretSpace-Server-Windows/releases/tag/v2.2.1) - 2026-11-15

SecretSpace Sync Server for Windows **2.2.1**: HTTPS with one command.

### What's new
- **Every connection ends gracefully**, over HTTPS too: an answer can no longer be lost when the server closes a connection.
- **Turn HTTPS on** from the Start Menu (*SecretSpace Server → Turn HTTPS on*) or with `SecretSpace-Server-Setup.exe tls`: it makes a certificate for the addresses this PC is reached at (EC P-256, valid ten years), keeps it in `%ProgramData%\SecretSpace Server` with the key readable by the service only, and restarts the server. It needs `openssl` on the PATH (Git for Windows has it).
- `tls show`, `tls off`, and `tls` again for a new certificate.
- **Fixed:** with HTTPS on, one connection that never finished its TLS handshake could hold up everyone. TLS 1.2 or newer only.

## [2.1.0](https://github.com/usermaneGermane/SecretSpace-Server-Windows/releases/tag/v2.1.0) - 2026-11-14

SecretSpace Sync Server **2.1.0**: the project's own name everywhere, and room for the new account format.

### What's new
- **Every name is SecretSpace now.** Until 2.0.0 a server still carried the project's old name inside (PassMan): its files, folders, service, user, settings and headers. They all have the current name now.
- **The account format of SecretSpace 4.** The server keeps accounts and vaults in the new format beside the old one. An account is converted by its owner's own app; a shared vault moves to the new format only once every member has updated, so nobody is locked out by someone else's update. `/health` lists `format-2`.
- **Older apps keep working.** SecretSpace 3 and 2.x sync with it exactly as before; the old header and settings names are still read.

### Updating a server from before 2.1.0
**The port, the token and the vaults do not change**, so no device needs a new setting.

On Windows, run `SecretSpace-Server-Installer.exe` as for any upgrade. It moves `%ProgramData%\PassMan Server` to `%ProgramData%\SecretSpace Server` and replaces the old task and firewall rule (*PassMan Sync Server*) with *SecretSpace Sync Server*. It needs Windows 10 or 11 (64-bit) and administrator rights. The installer is not code-signed, so SmartScreen may ask: *More info → Run anyway*.

**Update the server before the apps:** SecretSpace 4 (Windows 4.0.0, Linux 2.0.0) needs 2.1.0.

## [2.0.0](https://github.com/usermaneGermane/SecretSpace-Server-Windows/releases/tag/v2.0.0) - 2026-11-12

SecretSpace Sync Server **2.0.0**: the server for **SecretSpace 3** (Windows 3.0.0, Linux 1.0.0), which keeps serving 2.x apps exactly as before.

### What's new since 1.x
- **Accounts for SecretSpace 3.** Each person has their own login; the server's token is only the sign-up code.
- **Several vaults per account**, each stored as a blob the server cannot open.
- **Sharing:** a vault can have members with roles (owner, editor, reader). The server refuses a reader's upload. Removing a member and giving the vault a new key happen in one step.
- **A log per vault** (uploads, members, key changes) that the vault's owners can read, and a log of logins.
- **Recovery** with the 12-word phrase, without the server ever seeing the phrase, the master password or a key.
- **Signed vault keys:** the server keeps the signature the apps make for every vault key, so an app can refuse a key that did not come from someone it trusts.
- **What the server never sees:** a master password, a Secret Key, a recovery phrase or a vault key.
- **2.x sync is unchanged:** the `/vault/<user>` routes and the token work exactly as in 1.x, on the same store.

The server itself is the same as the test version 2.0.0-alpha.5. The API is described in the README under *API v2*.

## [2.0.0-alpha.5](https://github.com/usermaneGermane/SecretSpace-Server-Windows/releases/tag/v2.0.0-alpha.5) - 2026-11-12 (pre-release)

SecretSpace Sync Server **2.0.0-alpha.5**: a **test version** for SecretSpace 3, and a **security fix**. For your 2.x vaults, the release marked **Latest** is all you need; it is not affected.

### Security fix
- **Who is affected:** anyone trying the SecretSpace 3 test clients Windows 3.0.0-alpha.6 / alpha.7 or Linux 1.0.0-alpha.6 / alpha.7. The 2.x clients and the `/vault/<user>` routes are not involved.
- **The problem:** the server stores each member's wrapped copy of a vault key, and a device took whatever copy the server listed. A dishonest server, or someone who broke into it, could wrap a key of its own, call it a new key generation, and read the vault the device uploaded under it at its next sync.
- **The fix** is mostly in the clients (Windows 3.0.0-alpha.8, Linux 1.0.0-alpha.8): the account that wraps a key signs it, and a device checks that signature before it takes a key.
- **The server's part:** it keeps the signature with each key and returns it. It does not verify signatures. The devices do, because the server is the party that is not trusted.
- **Update both:** the alpha.8 clients sync only the Personal vault with an older server.

### What changed
- `key_sig` in `POST /v2/vaults` and `PUT /v2/vaults/<id>/members/<user>`; `key_sigs` in `POST /v2/vaults/<id>/rotate`.
- `key_sig` and `key_signer` with each vault in `/v2/me`. `key_signer` is always the account whose session sent the key.
- `PUT /v2/vaults/<id>/key-sig`: a member signs the key it already holds, for vaults made before this version.
- `/health` now lists `"features": ["vaults", "sharing", "recovery", "signed-keys"]`.
- **2.x sync is unchanged.**
- The API is described in the README under *API v2*.

## [2.0.0-alpha.4](https://github.com/usermaneGermane/SecretSpace-Server-Windows/releases/tag/v2.0.0-alpha.4) - 2026-11-12 (pre-release)

SecretSpace Sync Server **2.0.0-alpha.4**: a **test version** for SecretSpace 3. For your 2.x vaults, the release marked **Latest** is all you need.

### What's new
- **Recovering an account with its 12-word phrase**, for the test clients Windows 3.0.0-alpha.7 and Linux 1.0.0-alpha.7:
  - a device that does not have the account gets its recovery copy from the server. The copy opens only with the phrase;
  - the device then sets a new master password and a new phrase. Every session of the account ends;
  - a new phrase can also be set from a logged-in device.
- **What the server never sees:** the phrase, the master password or any key that opens a vault. It checks a value the device can only make after opening the account's keys, and stores that value as a hash.
- **Names cannot be probed:** asking for the recovery copy of a name with no account returns a made-up one.
- Wrong recovery attempts count together with wrong logins.
- `_v2/logins.log` now also records recoveries, failed recoveries and phrase changes.
- `/health` now lists `"features": ["vaults", "sharing", "recovery"]`.
- **2.x sync is unchanged:** the `/vault/<user>` routes and the token work exactly as in 1.x.
- Accounts made with earlier 2.0 test versions keep working. They become recoverable on the server after their next sync from an alpha.7 client.
- The API is described in the README under *API v2*.

## [2.0.0-alpha.3](https://github.com/usermaneGermane/SecretSpace-Server-Windows/releases/tag/v2.0.0-alpha.3) - 2026-11-11 (pre-release)

SecretSpace Sync Server **2.0.0-alpha.3**: a **test version** for SecretSpace 3. For your 2.x vaults, the release marked **Latest** is all you need.

### What's new
- **Sharing a vault between accounts**, for the test clients Windows 3.0.0-alpha.6 and Linux 1.0.0-alpha.6:
  - a vault can have several members, each an owner, an editor or a reader;
  - the server refuses a reader's upload;
  - a member can leave a vault; a vault always keeps at least one owner.
- **Removing a member changes the vault's key.** The owner's device sends the vault under a new key in one call; the earlier revisions (under the old key) are dropped, and an upload still made under the old key is refused.
- **What the server never sees:** a vault's key. A new member's copy arrives wrapped to their public key by the owner's device.
- **A log.**
  - `_v2/vaults/<id>/audit.log` for each vault: uploads, members added or removed, key changes. The vault's owners can read it in the app.
  - `_v2/logins.log`: logins, failed logins, accounts made, password changes. Read it on the server.
  - It holds no vault content, keys or names, and nothing about who viewed or copied an entry. Files rotate at 2 MB.
- `/health` now lists `"features": ["vaults", "sharing"]`.
- An account whose name contains a space can now log in.
- **2.x sync is unchanged:** the `/vault/<user>` routes and the token work exactly as in 1.x.
- Accounts and vaults made with 2.0.0-alpha.1 or alpha.2 keep working.
- The API is described in the README under *API v2*.

## [2.0.0-alpha.2](https://github.com/usermaneGermane/SecretSpace-Server-Windows/releases/tag/v2.0.0-alpha.2) - 2026-11-11 (pre-release)

SecretSpace Sync Server **2.0.0-alpha.2**: a **test version** for SecretSpace 3. For your 2.x vaults, the release marked **Latest** is all you need.

### What's new
- **Several vaults per account**, for the test clients Windows 3.0.0-alpha.5 and Linux 1.0.0-alpha.5:
  - an account can have up to 50 vaults besides its personal one;
  - new calls to create, rename and delete a vault (`POST /v2/vaults`, `PUT /v2/vaults/<id>/name`, `DELETE /v2/vaults/<id>`);
  - only a vault's owner can rename or delete it.
- **A deleted vault is moved, not erased:** its folder goes to `_v2/deleted/` inside the vault store.
- **What the server never sees:** a vault's key or its name. Both arrive encrypted.
- `/health` now lists `"features": ["vaults"]`, so a client can tell an older 2.0 server apart.
- **2.x sync is unchanged:** the `/vault/<user>` routes and the token work exactly as in 1.x.
- Accounts made with 2.0.0-alpha.1 keep working.
- The API is described in the README under *API v2*.

## [2.0.0-alpha.1](https://github.com/usermaneGermane/SecretSpace-Server-Windows/releases/tag/v2.0.0-alpha.1) - 2026-11-10 (pre-release)

SecretSpace Sync Server **2.0.0-alpha.1**: a **test version** for SecretSpace 3. For your 2.x vaults, the release marked **Latest** is all you need.

### What's new
- **Accounts for SecretSpace 3** (API v2), for the test clients Windows 3.0.0-alpha.3 and Linux 1.0.0-alpha.3:
  - sign-up, with the server's token as the sign-up code;
  - login sessions (12 h);
  - a personal vault per account, with the same revision and conflict rules as 2.x.
- **What the server never sees:** a master password, a Secret Key or a vault key.
- **2.x sync is unchanged:** the `/vault/<user>` routes and the token work exactly as in 1.x, so 2.x clients keep syncing with this server.
- **Where account data lives:** `_v2/` inside the vault store, so a backup of the store includes it.
- The API is described in the README under *API v2*.

## [1.2.0](https://github.com/usermaneGermane/SecretSpace-Server-Windows/releases/tag/v1.2.0) - 2026-11-09

SecretSpace Sync Server for Windows **1.2.0**.

### What's new
- **Renamed from PassMan to SecretSpace.** The installer (`SecretSpace-Server-Installer.exe`), its Settings → Apps entry and the Start Menu folder carry the new name; the old `PassMan Server` Start Menu folder is removed on upgrade.
- **Unchanged, so an upgrade finds and replaces it:**
  - the programs `PassMan-Server.exe` and `PassMan-Server-Setup.exe`;
  - the task and firewall rule **PassMan Sync Server**;
  - `%ProgramData%\PassMan Server` (settings, token, vaults);
  - the sync protocol.
- Licence: GPL-3.0-only (was MIT), and a `SECURITY.md`.

The server itself behaves exactly as 1.1.2. Upgrading is optional.

## [1.1.2](https://github.com/usermaneGermane/SecretSpace-Server-Windows/releases/tag/v1.1.2) - 2026-11-06

PassMan Sync Server for Windows 1.1.2.

### What's new

- 1.1.2: MIT licence added, and neutral example addresses in the setup help and README. The server itself is unchanged, so there is no need to upgrade from 1.1.1.

## [1.1.1](https://github.com/usermaneGermane/SecretSpace-Server-Windows/releases/tag/v1.1.1) - 2026-10-12

PassMan Sync Server for Windows 1.1.1.

### What's new

- 1.1.1: HTTP tests for the server (79). They found two small issues, now fixed: `/vault/<user>/meta/<anything>` returned the meta (now 404), and the access log kept query strings.
- 1.1.0: `setup --allow-from` lets extra addresses through the firewall rule.
