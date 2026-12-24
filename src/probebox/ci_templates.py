"""CI workflow templates written by `probebox init --ci github|gitlab`.

Each template is a reviewable file the maintainer commits: the path decision runs inside the generated
workflow with the embedded standard-library script below, and the scan step calls `probebox scan` with
the regression gates and the trusted baseline. Nothing here reads `.env`, contacts a network or looks
at target credentials; the only side effect is one atomically written CI file.
"""

from __future__ import annotations

import re
from pathlib import Path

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
# The first release that carries what these templates call: MVP-1 (`--junit`, `--ci-summary`, the action's
# `probebox-version`/`disable-comment` inputs and the sticky-comment script) and MVP-2A (`--baseline`,
# `--baseline-source`, `--fail-on-regression`, `--fail-on-benign-regression`, `--fail-on-severity`). The
# last release before them, 1.8.4, rejects those arguments, so a template pinned to it cannot run.
MIN_PINNED_VERSION = "1.9.0"
_RELEASED_VERSION = re.compile(r"^([0-9]+)\.([0-9]+)\.([0-9]+)$")
# Root documentation files and the docs directory are documentation; any other Markdown (SKILL.md,
# AGENTS.md, prompts) runs the scan. Keeping the list here keeps both templates and their summary in step.
DOC_WHITELIST = (
    "docs/**", "README.md", "README_*.md", "CHANGELOG.md", "CONTRIBUTING.md", "SECURITY.md",
    "CODE_OF_CONDUCT.md", "LICENSE*",
)


class CiInitError(ValueError):
    """The CI template cannot be generated as asked."""


def _released_version(text: str) -> tuple[int, int, int] | None:
    match = _RELEASED_VERSION.fullmatch(text)
    return (int(match[1]), int(match[2]), int(match[3])) if match else None


def resolve_version(requested: str | None) -> str:
    """The released ProbeBox version pinned in the template; at least MIN_PINNED_VERSION."""
    minimum = _released_version(MIN_PINNED_VERSION)
    if requested is not None:
        candidate = requested.strip()
        parsed = _released_version(candidate)
        if parsed is None:
            raise CiInitError(
                f"--probebox-version must be a released version such as {MIN_PINNED_VERSION}: digits separated "
                "by dots, with no dev, local or pre-release suffix.")
        if parsed < minimum:
            raise CiInitError(
                f"--probebox-version {candidate} is older than {MIN_PINNED_VERSION}, the first release with the "
                "CI summary, JUnit, sticky comment and baseline regression gates these templates use.")
        return candidate
    installed = _released_version(__version__)
    if installed is None:
        raise CiInitError(
            f"the installed ProbeBox version '{__version__}' is a development build, so no released version "
            f"can be pinned; pass --probebox-version with a released version {MIN_PINNED_VERSION} or newer, "
            f"such as --probebox-version {MIN_PINNED_VERSION}.")
    if installed < minimum:
        raise CiInitError(
            f"the installed ProbeBox version {__version__} is older than {MIN_PINNED_VERSION}, the first release "
            "with the CI summary, JUnit, sticky comment and baseline regression gates these templates use; "
            f"pass --probebox-version {MIN_PINNED_VERSION} or newer.")
    return __version__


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


def render(provider: str, version: str) -> str:
    """The complete template text for one provider, with the pinned version and shared decision script."""
    if provider not in DEFAULT_OUTPUTS:
        raise CiInitError("--ci must be one of: " + ", ".join(PROVIDERS))
    template, script_indent = (GITHUB_TEMPLATE, 10) if provider == "github" else (GITLAB_TEMPLATE, 6)
    text = template.replace("@@DECIDE@@", _indent(DECISION_SCRIPT, script_indent))
    for placeholder, value in (
        ("@@VERSION@@", version),
        ("@@MIN_VERSION@@", MIN_PINNED_VERSION),
        ("@@WHITELIST@@", ", ".join(DOC_WHITELIST)),
        ("@@BASELINE@@", BASELINE_PATH),
        ("@@CONFIG@@", SCAN_CONFIG),
        ("@@RESULTS@@", RESULTS_DIR),
        ("@@DEFAULT_OUTPUT@@", DEFAULT_OUTPUTS[provider].as_posix()),
        ("@@MARKER@@", DECIDE_MARKER),
    ):
        text = text.replace(placeholder, value)
    return text


def generate_ci(
    *, provider: str, output: Path | None, probebox_version: str | None, force: bool,
) -> Path:
    """Render and atomically write one CI template. Any existing target is kept unless `force` is set."""
    version = resolve_version(probebox_version)
    text = render(provider, version)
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
    return target
