"""What the release workflows (.github/workflows/build.yml, auto-tag.yml)
rely on in the repo, checked on every pull request instead of only when a
version is released."""

import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import build                                                   # noqa: E402

PROJECT = build.project_dir()
VERSION = build.app_version(PROJECT)
sys.path.insert(0, os.path.join(PROJECT, "server"))

import secretspace_setup                                       # noqa: E402


def read(*parts):
    with open(os.path.join(PROJECT, *parts), encoding="utf-8") as f:
        return f.read()


BUILD = read(".github", "workflows", "build.yml")
AUTO_TAG = read(".github", "workflows", "auto-tag.yml")
TESTS = read(".github", "workflows", "tests.yml")


def test_the_version_has_its_release_notes_and_changelog_entry():
    assert read("release-notes", f"{VERSION}.md").strip()
    assert f"## [{VERSION}](" in read("CHANGELOG.md")


def test_auto_tag_reads_the_version_and_starts_the_release():
    assert 'paths: ["server/version.py"]' in AUTO_TAG
    [pattern] = re.findall(r'"\$version" =~ (\^\S+\$) \]\]', AUTO_TAG)
    assert re.fullmatch(pattern, VERSION)
    # Its sed line, on the real file.
    [line] = [x for x in read("server", "version.py").splitlines()
              if re.fullmatch(r'__version__ = "([^"]+)"', x)]
    assert line == f'__version__ = "{VERSION}"'
    assert "'s/^__version__ = \"([^\"]+)\"$/\\1/p' server/version.py" in AUTO_TAG
    # On the tag: build.yml releases only when its ref is one.
    assert 'gh workflow run build.yml --ref "$tag"' in AUTO_TAG
    assert re.search(r"^  workflow_dispatch:$", BUILD, re.M)
    assert "    if: startsWith(github.ref, 'refs/tags/v')\n" in BUILD
    # The built-in token only, allowed to tag and to start a workflow.
    assert "contents: write" in AUTO_TAG and "actions: write" in AUTO_TAG
    assert "secrets." not in AUTO_TAG


def test_the_release_waits_for_every_test_job_of_main():
    """Renaming a job of tests.yml, or changing the matrix, must change them."""
    [required] = re.findall(r"^\s*required=\((.*)\)$", BUILD, re.M)
    names = re.findall(r'"([^"]+)"', required)
    assert re.findall(r"^  (\w+):$", TESTS.split("\njobs:\n")[1], re.M) == \
        ["pytest"]
    [matrix] = re.findall(r"python-version: \[(.*)\]", TESTS)
    assert names == ["installer"] + [f"pytest ({p})" for p in
                                     re.findall(r'"([^"]+)"', matrix)]
    assert re.search(r"^  installer:$", BUILD, re.M)


def test_the_files_have_the_names_the_update_button_downloads():
    [draft] = re.findall(r"gh release create (.*?)\n          fi", BUILD, re.S)
    assert draft.split()[-2:] == [secretspace_setup.INSTALLER,
                                  secretspace_setup.SUMS]
    assert f'upload "$TAG" {secretspace_setup.INSTALLER} ' \
           f"{secretspace_setup.SUMS} --clobber" in BUILD


def test_publishing_comes_after_every_check():
    release = BUILD[BUILD.index("\n  release:\n"):]
    assert re.findall(r"^      - name: (.*)$", release, re.M) == [
        "The tagged commit is on main and its tests passed",
        "Draft release",
        "The draft's files are the ones built",
        "Publish"]
    before, after = BUILD.split("      - name: Publish\n")
    assert "--draft=false" not in before and "--draft=false" in after
    assert "gh release create \"$TAG\" --draft --verify-tag" in before
    assert "    needs: installer\n" in release
