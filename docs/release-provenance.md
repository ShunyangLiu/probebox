# Release Provenance

## Current release contract

For new releases after `v1.8.0`, a protected `v*` tag must name the version in `pyproject.toml`, and its commit must be an ancestor of `main`. `.github/workflows/release.yml` enforces both checks before the candidate can be published.

The release workflow builds one wheel and source distribution, verifies those exact bytes across the supported operating systems and Python versions, and publishes them through PyPI OIDC only after every check passes. The SHA-256 digests in each GitHub Release identify the published artifacts.

## Main-only commit-message cleanup on 2026-12-14

On 2026-12-14, machine-generated co-author trailers were removed from commit messages on the default branch. **No file contents were changed.** The already-published tags were deliberately not moved or recreated: their original commits remain the source identities referenced by the GitHub Releases, release workflow runs, and PyPI/OIDC provenance.

Consequently, `v1.0.0` through `v1.8.0` are not ancestors of the cleaned `main` history. This is an intentional exception for those ten existing releases, not a change to the ancestry requirement for future tags. The table below binds every published tag commit to the commit on `main` with the identical Git tree.

| Release | Published tag commit (immutable) | Same-tree commit on `main` | Git tree |
|---|---|---|---|
| `v1.0.0` | `664eaaace9bd83f5478690c11fae67b6fe27cd81` | `95d40399d686315d8ee7f5f694269ab151259cfe` | `8b1bdb734ee05d06649af3bd3107372721b7c537` |
| `v1.1.0` | `72ce0bae20a4d08e7e05f199bd2efccccb7eecb4` | `2ef2b05b1891fa368b2a6d9ac07f96510f6e006e` | `506bb46334a4dbcda682be996cf0eb1ba1cbcbde` |
| `v1.2.0` | `7434515d9edec85bd6e39ff09f62ec8c1c3dacbf` | `f85e73df33638540b307751f854c8f4d2468424e` | `c26519a471310b958a3d724afcf875a2d5aa5c1b` |
| `v1.3.0` | `c5d080a1fa9f5a55add8efdeeea525c2484092a2` | `35f94b4e822c903497375bc7f92cdfa5ab08c25b` | `0ab94a764689de739f51e6a70759c5131b2b227f` |
| `v1.4.0` | `63cc4047f8d364fcd3a82273fe9be9135e82ddd7` | `c7475367085a1556905ddd4a56a054ea12c26a3f` | `ec8c7602913738ac0f8f600bd08c163bc0a8485e` |
| `v1.5.0` | `530139e644d3f98f788aa6fc0bf4a8d964e98751` | `c442a9856ba4ae398798bd84a3c03ced1e2ec12b` | `fed52ccca82043c64ec4ae7add922ccf67b95b40` |
| `v1.6.0` | `8b696e2efbf0058c12ab64285265b17e4e321b72` | `740eede2028fcb49b73d5bd684425a1e33ca6d7d` | `96c910dc112052c614bd717b3bc5d158f3809cd8` |
| `v1.6.1` | `5226648e5d1aeb4077072218539dc9ac5ede3031` | `ce7c21ef0c4072f1a40c73bbebf57add2af87060` | `5b04a94ae97b3838ec6e34b290ce7337c47cc8a5` |
| `v1.7.0` | `ea0cf2c41134a9e9c3d06ca9271cbe855719c518` | `495d29b5712ac53dbd8193856f52acaf825ab2e5` | `010c1a63353d349641c5c964758a9c3da1edaaae` |
| `v1.8.0` | `7fc9f0b5bd9b54119809ed637c6d8767ef4a85d8` | `7eed10a5431c08f9483b72d41910f2152337c8c8` | `231b87b55820db3fdf8abc9f94fe227620188608` |

A same-tree mapping proves that the checked-out files are identical; it does not claim that the two commit objects or their messages are identical. Artifact identity is separately established by the release run and the artifact SHA-256 digest.

## Verify a historical mapping

For example, to verify `v1.8.0` after fetching `origin/main` and the tags:

```bash
TAG=v1.8.0
MAPPED=7eed10a5431c08f9483b72d41910f2152337c8c8

# The tag and its cleaned main counterpart contain exactly the same files.
git diff --exit-code "$TAG" "$MAPPED"

# The cleaned counterpart belongs to the current main history.
git merge-base --is-ancestor "$MAPPED" origin/main

# The protected tag still resolves to its original published commit.
test "$(git rev-parse "$TAG^{commit}")" = "7fc9f0b5bd9b54119809ed637c6d8767ef4a85d8"
```

Apply the same three checks to any row in the table. A future release does not use this exception: its new tag must satisfy the normal ancestor check in `release.yml`.
