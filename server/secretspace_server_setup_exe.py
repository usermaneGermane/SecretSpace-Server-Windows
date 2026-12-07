"""
SecretSpace-Server-Setup.exe -- changes the Windows server's settings.

    SecretSpace-Server-Setup.exe               a menu of the below (double-click it)
    SecretSpace-Server-Setup.exe setup         network and port
    SecretSpace-Server-Setup.exe new-token     replace the token
    SecretSpace-Server-Setup.exe show-token    print the token
    SecretSpace-Server-Setup.exe remove        remove the tasks and firewall rules
    SecretSpace-Server-Setup.exe admin password NAME   a web admin's password
    SecretSpace-Server-Setup.exe admin-helper  the admin page's helper (its
                                               SYSTEM task runs this)

It installs nothing and unpacks nothing: it rewrites
%ProgramData%\\SecretSpace Server\\sync.env, replaces the firewall rule and the
startup task, and restarts the server. Installing and upgrading the program
is SecretSpace-Server-Installer.exe's job, which runs this once at the end.

Every command needs administrator rights; started without them, it asks
Windows (the UAC prompt) to run it elevated, in a new window.
"""

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import secretspace_setup                                            # noqa: E402
import secretspace_server                                           # noqa: E402
from version import __version__                                     # noqa: E402

# Built, there is no version.py beside the server for it to read; the admin
# helper (`admin-helper`, which this program runs as) compares it with the
# newest release before an update.
secretspace_server.SERVER_VERSION = __version__


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    if not argv:
        # Double-clicked: the menu -- network and port, or the token. It
        # stays open until Close, so what it printed can be read.
        argv = ["menu"]
    wants_help = "-h" in argv or "--help" in argv
    if getattr(sys, "frozen", False) and not wants_help \
            and not secretspace_setup.is_admin("windows"):
        if not secretspace_setup.relaunch_as_admin(argv):
            sys.exit("This needs administrator rights.")
        return
    secretspace_setup.main(argv)


if __name__ == "__main__":
    main()
