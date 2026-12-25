"""CI workflow templates written by `probebox init --ci github|gitlab`.

Each template is a reviewable file the maintainer commits: the path decision runs inside the generated
workflow with the embedded standard-library script below, and the scan step calls `probebox scan` with
the regression gates and the trusted baseline. Nothing here reads `.env`, contacts a network or looks
at target credentials; the only side effect is one atomically written CI file.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path

from probebox._ci_comment_body import SCRIPT as COMMENT_BODY_SCRIPT
from probebox._ci_template_github import TEMPLATE as GITHUB_TEMPLATE
from probebox._ci_template_gitlab import TEMPLATE as GITLAB_TEMPLATE
from probebox._safefs import atomic_write, is_link
from probebox._version import __version__

PROVIDERS = ("github", "gitlab")
DEFAULT_OUTPUTS = {
    "github": Path(".github/workflows/probebox.yml"),
    "gitlab": Path(".gitlab/ci/probebox.yml"),
}
BASELINE_PATH = "ci/probebox-baseline/report.json"
SCAN_CONFIG = "scan.yaml"
RESULTS_DIR = "results"
DECIDE_MARKER = "PROBEBOX_DECIDE"
# Minimum supported version: the release line that carries what these templates call, MVP-1 (`--junit`,
# `--ci-summary`, the action's `probebox-version`/`disable-comment` inputs and the sticky-comment script) and
# MVP-2A (`--baseline`, `--baseline-source`, `--fail-on-regression`, `--fail-on-benign-regression`,
# `--fail-on-severity`). The published 1.8.4 predates them, and 1.9.0 is planned but not yet released. This
# offline command checks only a version number's format and this floor; it never contacts PyPI or GitHub.
MIN_PINNED_VERSION = "1.9.0"
# Transitional pin: while this development tree still reports the published 1.8.4 and 1.9.0 is unreleased,
# an invocation without --probebox-version pins this reviewed MVP-2A commit instead of a tag or PyPI version.
# It is an ancestor of this branch, so pushing the branch makes it reachable on origin.
TRANSITIONAL_VERSION = "1.8.4"
TRANSITIONAL_COMMIT = "2cbd57c51d67750a57950088ab7fb0019e2988ac"
ARCHIVE_URL = "https://github.com/ShunyangLiu/probebox/archive/" + TRANSITIONAL_COMMIT + ".zip"
_RELEASED_VERSION = re.compile(r"^([0-9]+)\.([0-9]+)\.([0-9]+)$")
# Root documentation files and the docs directory are documentation; any other Markdown (SKILL.md,
# AGENTS.md, prompts) runs the scan. Keeping the list here keeps both templates and their summary in step.
DOC_WHITELIST = (
    "docs/**", "README.md", "README_*.md", "CHANGELOG.md", "CONTRIBUTING.md", "SECURITY.md",
    "CODE_OF_CONDUCT.md", "LICENSE*",
)


class CiInitError(ValueError):
    """The CI template cannot be generated as asked."""


@dataclass(frozen=True)
class Pin:
    """What the template references: a release (tag + PyPI version) or the transitional source commit."""

    ref: str  # version tag ("v1.9.0") or full commit SHA for action/checkout/archive references
    version: str | None  # released X.Y.Z, or None when pinned to the source commit
    commit: str | None  # full SHA when pinned to source, else None
    note: str  # printed after writing: what the offline check did not verify

    @classmethod
    def release(cls, version: str, note: str = "") -> Pin:
        return cls(ref="v" + version, version=version, commit=None, note=note)


def _released_version(text: str) -> tuple[int, int, int] | None:
    match = _RELEASED_VERSION.fullmatch(text)
    return (int(match[1]), int(match[2]), int(match[3])) if match else None


def resolve_pin(requested: str | None) -> Pin:
    """The version or source commit to pin. Offline this checks only format and the minimum."""
    minimum = _released_version(MIN_PINNED_VERSION)
    if requested is not None:
        candidate = requested.strip()
        parsed = _released_version(candidate)
        if parsed is None:
            raise CiInitError(
                f"--probebox-version must be a version number such as {MIN_PINNED_VERSION} (X.Y.Z): digits "
                "separated by dots, with no dev, local or pre-release suffix.")
        if parsed < minimum:
            raise CiInitError(
                f"--probebox-version {candidate} is older than the minimum supported version {MIN_PINNED_VERSION}; "
                "earlier releases such as 1.8.4 lack the CI summary, JUnit, sticky comment and baseline "
                "regression gates these templates call.")
        note = (f"Note: {candidate} was checked only for its version number and the minimum supported version "
                f"{MIN_PINNED_VERSION}. This command made no network request: confirm that the GitHub tag "
                f"v{candidate} and the PyPI package probebox=={candidate} exist before committing the workflow.")
        return Pin.release(candidate, note)
    installed = _released_version(__version__)
    if installed is None:
        raise CiInitError(
            f"the installed ProbeBox version '{__version__}' is a development build, so no version can be pinned "
            f"from it; pass --probebox-version with a version number {MIN_PINNED_VERSION} or newer, such as "
            f"--probebox-version {MIN_PINNED_VERSION}. init --ci checks only the format and that minimum; confirm "
            "the release tag and PyPI package exist before committing the template.")
    if __version__ == TRANSITIONAL_VERSION:
        note = (f"Note: installed ProbeBox {TRANSITIONAL_VERSION} predates the CI features these templates call "
                "and no newer release is pinned, so the template references the reviewed MVP-2A source commit "
                f"{TRANSITIONAL_COMMIT} (GitHub action and comment script ref; GitLab source archive "
                f"{ARCHIVE_URL}). That commit must be visible on origin: push this branch (or the commit) before "
                f"the workflow runs. Switch to a release tag and PyPI package once {MIN_PINNED_VERSION} is "
                "published.")
        return Pin(ref=TRANSITIONAL_COMMIT, version=None, commit=TRANSITIONAL_COMMIT, note=note)
    if installed < minimum:
        raise CiInitError(
            f"the installed ProbeBox version {__version__} is older than the minimum supported version "
            f"{MIN_PINNED_VERSION} (earlier releases lack the CI summary, JUnit, sticky comment and baseline "
            f"regression gates these templates call); pass --probebox-version {MIN_PINNED_VERSION} or newer. "
            "init --ci checks only the version number and that minimum; it does not contact PyPI or GitHub.")
    note = (f"Note: {__version__} was checked only for its version number and the minimum supported version "
            f"{MIN_PINNED_VERSION}. Confirm that the GitHub tag v{__version__} and the PyPI package "
            f"probebox=={__version__} exist before committing the workflow.")
    return Pin.release(__version__, note)


def _pin_text(pin: Pin) -> dict[str, str]:
    """Placeholder values for the provider templates, pinning a release or the transitional source commit."""
    if pin.version is not None:
        pin_header = (
            f"# ProbeBox version pinned: {pin.version} (minimum supported version: {MIN_PINNED_VERSION}). "
            "`probebox init --ci`\n"
            f"# checks only the version number and that minimum; it does not contact PyPI or GitHub. Confirm that the\n"
            f"# release tag ShunyangLiu/probebox@v{pin.version} and the PyPI package probebox=={pin.version} exist "
            "before\n"
            "# committing this workflow. Upgrade by changing every reference the header names."
        )
        github_version_line = f'          probebox-version: "{pin.version}"'
        gitlab_variables = f'    PROBEBOX_VERSION: "{pin.version}"'
        gitlab_install = '      python3 -I -m pip install --quiet "probebox==${PROBEBOX_VERSION}"'
    else:
        pin_header = (
            f"# ProbeBox source pinned to commit {pin.commit}: the reviewed MVP-2A code, because the installed\n"
            f"# version {TRANSITIONAL_VERSION} predates the CI features this workflow calls and {MIN_PINNED_VERSION} "
            "is not released\n"
            "# yet. This commit must be visible on origin (push this branch or the commit) before the workflow "
            "runs;\n"
            "# replace the commit with a release tag and PyPI version once the release exists. `probebox init --ci`\n"
            "# checks only the reference shape; it does not contact GitHub or PyPI."
        )
        github_version_line = ""
        gitlab_variables = f'    PROBEBOX_ARCHIVE: "{ARCHIVE_URL}"'
        gitlab_install = '      python3 -I -m pip install --quiet "$PROBEBOX_ARCHIVE"'
    return {
        "@@PIN_HEADER@@": pin_header,
        "@@REF@@": pin.ref,
        "@@GITHUB_VERSION_LINE@@": github_version_line,
        "@@GITLAB_VARIABLES@@": gitlab_variables,
        "@@GITLAB_INSTALL@@": gitlab_install,
    }


# The path decision shared by both templates. It only prints and writes the files named by the CI runner
# (GITHUB_OUTPUT / GITHUB_STEP_SUMMARY for GitHub, PROBEBOX_OUTPUT for GitLab) and never reads repo files:
# git itself is asked for the changed file list. Any doubt (unknown or all-zero commit, failed diff,
# more than MAX_CHANGED_FILES entries, an event without a confirmed change list) runs the scan.
DECISION_SCRIPT = r'''
import os
import re
import subprocess

MAX_CHANGED_FILES = 1000
DOC_WHITELIST = (
    "docs/**", "README.md", "README_*.md", "CHANGELOG.md", "CONTRIBUTING.md", "SECURITY.md",
    "CODE_OF_CONDUCT.md", "LICENSE*",
)
SHA_PATTERN = re.compile(r"[0-9a-fA-F]{40}(?:[0-9a-fA-F]{24})?")


def raw(name):
    return os.environ.get(name, "")


def setting(name):
    return raw(name).strip()


def truthy(value):
    return value.strip().lower() in ("1", "true", "yes", "on")


def glob_regex(pattern):
    """POSIX-style path pattern: ** spans directories, * and ? stay inside one path segment."""
    out = []
    index = 0
    while index < len(pattern):
        char = pattern[index]
        if char == "*":
            if pattern.startswith("**/", index):
                out.append("(?:.*/)?")
                index += 3
            elif pattern.startswith("**", index):
                out.append(".*")
                index += 2
            else:
                out.append("[^/]*")
                index += 1
        elif char == "?":
            out.append("[^/]")
            index += 1
        else:
            out.append(re.escape(char))
            index += 1
    return re.compile("^" + "".join(out) + "$")


def matches(path, patterns):
    return any(glob_regex(pattern).match(path) for pattern in patterns)


def path_patterns(value):
    patterns = []
    for line in value.splitlines():
        for item in line.split(","):
            item = item.strip()
            if item:
                patterns.append(item)
    return patterns


def git_diff(args):
    """Changed paths from `git diff --name-only --no-renames`, or None when the list is not confirmed."""
    try:
        done = subprocess.run(
            ["git", *args], capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=120,
        )
    except (OSError, subprocess.SubprocessError):
        return None
    if done.returncode != 0:
        return None
    return [line for line in done.stdout.splitlines() if line]


def valid_sha(value):
    return bool(SHA_PATTERN.fullmatch(value)) and set(value) != {"0"}


def decide():
    if truthy(setting("PROBEBOX_FORCE_RUN")):
        return True, "force-run was requested", None, None
    event = setting("PROBEBOX_EVENT")
    changed = None
    if event in ("pull_request", "merge_request_event"):
        base, head = setting("PROBEBOX_BASE_SHA"), setting("PROBEBOX_HEAD_SHA")
        if not valid_sha(base) or not valid_sha(head):
            return True, "the pull request base or head commit cannot be confirmed", None, None
        changed = git_diff(["diff", "--name-only", "--no-renames", base + "..." + head])
        if changed is None:
            return True, "the pull request change list could not be computed", None, None
    elif event == "push":
        before, after = setting("PROBEBOX_BEFORE_SHA"), setting("PROBEBOX_AFTER_SHA")
        if not valid_sha(before) or not valid_sha(after):
            return True, "the pushed before or after commit cannot be confirmed", None, None
        changed = git_diff(["diff", "--name-only", "--no-renames", before + ".." + after])
        if changed is None:
            return True, "the pushed change list could not be computed", None, None
    else:
        return True, "event " + (event or "unknown") + " runs the scan without a path filter", None, None
    narrowed = path_patterns(raw("PROBEBOX_PATHS"))
    if len(changed) > MAX_CHANGED_FILES:
        return True, "the change list has more than %d entries" % MAX_CHANGED_FILES, narrowed or None, len(changed)
    if narrowed:
        hits = [path for path in changed if matches(path, narrowed)]
        reason = "%d of %d changed file(s) match PROBEBOX_PATHS" % (len(hits), len(changed))
        return bool(hits), reason, narrowed, len(changed)
    outside = [path for path in changed if not matches(path, DOC_WHITELIST)]
    if outside:
        reason = "%d of %d changed file(s) are outside the documentation and license whitelist" % (
            len(outside), len(changed))
    else:
        reason = "all %d changed file(s) are documentation or license files" % len(changed)
    return bool(outside), reason, None, len(changed)


def one_line(text):
    return " ".join(str(text).split())[:300]


def summary_markdown(should_run, reason, patterns, count):
    lines = ["### ProbeBox CI path decision", "",
             "- **Result:** %s - %s" % ("run" if should_run else "skipped", reason)]
    if patterns:
        shown = ", ".join("`" + one_line(p).replace("`", "'") + "`" for p in patterns[:50])
        more = " (+%d more)" % (len(patterns) - 50) if len(patterns) > 50 else ""
        lines.append("- **Path rule:** narrowed by `PROBEBOX_PATHS`: " + shown + more)
        lines.append("- **Coverage:** only changes matching the list above run the scan; other changes are skipped.")
    else:
        shown = ", ".join("`" + pattern + "`" for pattern in DOC_WHITELIST)
        lines.append("- **Path rule:** default (skip changes only in " + shown + ")")
        lines.append("- **Coverage:** any change outside the documentation and license whitelist runs the scan.")
    if count is not None:
        lines.append("- **Changed files considered:** %d" % count)
    return "\n".join(lines) + "\n"


def main():
    should_run, reason, patterns, count = decide()
    lines = ("PROBEBOX_SHOULD_RUN=%s\n" % ("true" if should_run else "false"),
             "PROBEBOX_REASON=%s\n" % one_line(reason),
             "PROBEBOX_PATHS_MODE=%s\n" % ("narrowed" if patterns else "default"))
    output = setting("PROBEBOX_OUTPUT")
    if output:
        # A fresh decision file holds only these three lines, never what a checkout left at that path.
        with open(output, "w", encoding="utf-8") as handle:
            handle.write("".join(lines))
    github_output = raw("GITHUB_OUTPUT").strip()
    if github_output:
        with open(github_output, "a", encoding="utf-8") as handle:
            handle.write("".join(lines))
    summary = summary_markdown(should_run, reason, patterns, count)
    print(summary, end="")
    summary_file = raw("GITHUB_STEP_SUMMARY").strip()
    if summary_file:
        with open(summary_file, "a", encoding="utf-8") as handle:
            handle.write(summary)


if __name__ == "__main__":
    main()
'''



def _indent(text: str, spaces: int) -> str:
    pad = " " * spaces
    return "\n".join(pad + line if line else line for line in text.strip("\n").splitlines())


def render(provider: str, pin: Pin | str) -> str:
    """The complete template text for one provider, with its pin and the shared embedded scripts."""
    if provider not in DEFAULT_OUTPUTS:
        raise CiInitError("--ci must be one of: " + ", ".join(PROVIDERS))
    if isinstance(pin, str):
        pin = Pin.release(pin)
    template, script_indent = (GITHUB_TEMPLATE, 10) if provider == "github" else (GITLAB_TEMPLATE, 6)
    text = template.replace("@@DECIDE@@", _indent(DECISION_SCRIPT, script_indent))
    text = text.replace("@@COMMENT_BODY@@", _indent(COMMENT_BODY_SCRIPT, 10))
    replacements = {
        "@@WHITELIST@@": ", ".join(DOC_WHITELIST),
        "@@BASELINE@@": BASELINE_PATH,
        "@@CONFIG@@": SCAN_CONFIG,
        "@@RESULTS@@": RESULTS_DIR,
        "@@DEFAULT_OUTPUT@@": DEFAULT_OUTPUTS[provider].as_posix(),
        "@@MARKER@@": DECIDE_MARKER,
        **_pin_text(pin),
    }
    for placeholder, value in replacements.items():
        text = text.replace(placeholder, value)
    return text


def generate_ci(
    *, provider: str, output: Path | None, probebox_version: str | None, force: bool,
) -> tuple[Path, Pin]:
    """Render and atomically write one CI template. Any existing target is kept unless `force` is set."""
    pin = resolve_pin(probebox_version)
    text = render(provider, pin)
    target = output if output is not None else DEFAULT_OUTPUTS[provider]
    if not target.name or target.name in (".", ".."):
        raise CiInitError("--output needs a file name.")
    if output is None and not target.resolve().is_relative_to(Path.cwd().resolve()):
        # A default path whose parent directory is a link can land outside the project; only an explicit
        # --output may name a place outside it.
        raise CiInitError(
            f"the default template path '{target}' resolves outside the current project; refusing to write "
            "through a linked directory. Pass --output to choose a path explicitly.")
    if is_link(target):
        raise CiInitError(f"'{target}' is a symbolic link; init does not write through links.")
    if target.exists() and (not force or not target.is_file()):
        raise CiInitError(f"'{target}' already exists. Review it, or pass --force to replace it.")
    target.parent.mkdir(parents=True, exist_ok=True)
    atomic_write(target, text)
    return target, pin
