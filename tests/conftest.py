"""
No test changes the rights of real files: the setup's Windows side works on a
stand-in that only records (test_windows_folders.py puts the real one back,
for scratch folders of its own).
"""

import os
import sys

import pytest

sys.path.insert(0, os.path.join(
    os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "server"))

import secretspace_setup                                            # noqa: E402

ADMINS = "S-1-5-32-544"


class FakeSecurity(secretspace_setup.WindowsSecurity):
    """Everything belongs to the administrators unless ``owners`` says
    otherwise ({path: SID}); ``applied`` records [path, service, kind]."""

    def __init__(self):
        self.owners, self.links, self.applied = {}, set(), []

    def admins(self):
        return {"S-1-5-21-1-1-1-1001"}

    def me(self):
        return "S-1-5-21-1-1-1-500"

    def owner(self, path):
        return self.owners.get(os.path.normpath(str(path)), ADMINS)

    def is_link(self, path):
        return os.path.normpath(str(path)) in self.links or \
            os.path.islink(path) or super().is_link(path)

    def apply(self, path, service, kind="own"):
        if self.is_link(path):
            raise OSError(f"{path} is a link")
        self.owners.pop(os.path.normpath(str(path)), None)
        self.applied.append((str(path), service, kind))

    def rights(self, path):
        """(service, kind) as last given to ``path``."""
        found = [a[1:] for a in self.applied
                 if os.path.normpath(a[0]) == os.path.normpath(str(path))]
        return found[-1] if found else None


@pytest.fixture(autouse=True)
def security(monkeypatch):
    fake = FakeSecurity()
    monkeypatch.setattr(secretspace_setup, "windows_security", fake)
    return fake
