# -*- mode: python ; coding: utf-8 -*-
#
# The Windows server's program folder, which SecretSpace-Server-Installer.exe
# ships. Two console programs sharing one _internal\ folder:
#
#   SecretSpace-Server.exe        the server; the startup task runs it
#   SecretSpace-Server-Setup.exe  network, port and token; installs nothing
#
# plus _internal\admin_assets\: the admin web page's font (Manrope, SIL Open
# Font License, its text beside it), which the server serves from its
# bundle folder (sys._MEIPASS).
#
# A folder build, not a single file, because a scheduled task should not
# unpack itself to %TEMP% on every boot. Standard library only, so it is
# small. Built by builder\build.py.
import os
import sys

SERVER = SPECPATH
sys.path.insert(0, SERVER)
from build_version import version_info   # Properties > Details

ICON = [os.path.join(SERVER, 'SecretSpace-logo.ico')]
# Nothing graphical: keep the GUI toolkits out even if installed.
EXCLUDES = ['tkinter', 'customtkinter', 'PIL']
# The admin page's font and its licence, as they are in server\admin_assets.
ADMIN_ASSETS = [(os.path.join(SERVER, 'admin_assets', name), 'admin_assets')
                for name in ('Manrope-Regular.ttf', 'Manrope-Bold.ttf',
                             'Manrope-OFL.txt')]


def program(script, name, description, datas=()):
    a = Analysis([os.path.join(SERVER, script)], pathex=[SERVER],
                 datas=list(datas), excludes=EXCLUDES, noarchive=False,
                 optimize=0)
    exe = EXE(PYZ(a.pure), a.scripts, [], exclude_binaries=True, name=name,
              debug=False, bootloader_ignore_signals=False, strip=False,
              upx=False, console=True, disable_windowed_traceback=False,
              argv_emulation=False, target_arch=None, codesign_identity=None,
              entitlements_file=None, icon=ICON,
              version=version_info(description, name + '.exe'))
    return a, exe


server_a, server_exe = program('secretspace_server_exe.py', 'SecretSpace-Server',
                               'SecretSpace sync server', ADMIN_ASSETS)
setup_a, setup_exe = program('secretspace_server_setup_exe.py',
                             'SecretSpace-Server-Setup',
                             'SecretSpace sync server setup')

coll = COLLECT(
    server_exe, setup_exe,
    server_a.binaries, server_a.datas,
    setup_a.binaries, setup_a.datas,
    strip=False,
    upx=False,
    upx_exclude=[],
    name='SecretSpace-Server',
)
