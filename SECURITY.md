# Security policy

SecretSpace keeps passwords, so security reports matter a lot to this
project. Thank you for taking the time.

## How to report a problem

Please **do not open a public issue, discussion or pull request** for a
security problem.

Report it privately through GitHub:

1. Open the **Security** tab of this repository.
2. Press **Report a vulnerability**.
3. Fill in the form. Only you and the maintainer can see it.

This is the only way to report a security problem. There is no email address.

If the problem is in another SecretSpace app or in the server, you can still
report it here, or in that app's repository. It will reach the same person.

## What to include

- Which app and version: Windows, Linux, Android, iPhone, the browser
  extension, or the Windows or Linux server. The version is in the app under
  Settings → About, in the installer or package name, or on the server's admin
  page.
- The operating system or device, and the server version if you sync.
- What you found and why it matters: what an attacker could do, and what they
  need first (for example "someone on the same network", "a copy of the
  server's files", "a program running as the same user").
- The steps to reproduce it, or a small proof of concept.
- Whether you found it in the code, by testing, or both.

**Never send real passwords, vault files, keys, recovery phrases or server
data** from your own or anyone else's setup. Make a test account with made-up
entries to show the problem.

## What to expect

SecretSpace is a one-person project, maintained in spare time. So:

- You will get an answer as soon as possible, on a best-effort basis. There is
  no fixed response time.
- You will be told whether the problem is confirmed, and kept informed while
  it is fixed.
- A fix is released for the latest version of each affected app. The release
  notes will name the problem once the fix is out, and credit you if you
  wish.
- Please give a reasonable time for a fix before you publish anything. If you
  plan to publish, say when, and the maintainer will try to agree on a date
  with you.

There is **no bug bounty** and no payment for reports.

## Supported versions

| Version | Supported |
|---|---|
| The latest 6.x release of each app and of the server | Yes |
| Older 6.x releases | No. Please update first and check the problem is still there. |
| Pre-releases (versions with `-alpha`, `-beta` or `-rc`) | Best effort; they are test versions |
| Anything before 6.0 | No. Please update the server, then every device. |

The SecretSpace apps and servers share one version number. Apps and a server
with the same major and minor version (x.y) work together. The browser
extension has its own version; its latest release is supported.

## Scope

In scope: everything in the SecretSpace repositories, for example the
encryption of vaults and accounts, the master password, Secret Key and
recovery phrase handling, sync and sharing, the server and its admin page,
the browser extension and its link to the desktop app, the AI agent (MCP)
access, biometric unlock on the phones, the installers and packages.

Out of scope, because SecretSpace does not claim to protect against them:

- malware or another person using your device while SecretSpace is unlocked,
  or a program running as your user;
- an administrator (root) of your device or of the server reading what the
  server stores in plain form (metadata such as usernames, IP addresses and
  sizes);
- denial of service by flooding a server with requests;
- problems that need a modified or very old app, or a pre-6.0 version.

If you are not sure whether something is in scope, report it anyway.

## What the server logs

The server writes down who connected, when and from which address: a line per
request, and audit lines for logins, changes to accounts and vaults, and what
the web admins do. It never logs passwords, keys, tokens or anything from
inside a vault. An admin can shorten the addresses or leave them out, and can
have audit lines removed after a number of days; by default addresses are in
full and no line is removed for its age. On Linux the request lines are in the
systemd journal, which has its own retention. Where each log is, how long it
stays and how to change it is in the servers' README, under *What the server
logs*.

## How SecretSpace is built

The security design, the threat model and the known limits are written down
in [SECURITY-DESIGN.md](https://github.com/usermaneGermane/SecretSpace-Client-Windows/blob/main/SECURITY-DESIGN.md).
A report that shows a difference between that document and the code is
welcome too.
