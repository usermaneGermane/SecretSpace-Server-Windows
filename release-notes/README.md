# Release notes

One file per version: `release-notes/<version>.md`, for example `5.1.9.md`
for the tag `v5.1.9`. It is the text of the GitHub release "SecretSpace Sync
Server for Windows <version>", as it is.

The release workflow ([`build.yml`](../.github/workflows/build.yml)) needs it: add it
in the same pull request that bumps `server/version.py`, because merging that
pull request tags and releases the version
([`auto-tag.yml`](../.github/workflows/auto-tag.yml)). A version whose notes
are missing or empty is not tagged, and a test checks that the current
version has them.

In plain words: what is new, who has to do something, how to update, and
which apps it works with. The files of older versions stay.
