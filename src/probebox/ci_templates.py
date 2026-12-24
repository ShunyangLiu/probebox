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
_RELEASED_VERSION = re.compile(r"^[0-9]+\.[0-9]+\.[0-9]+$")


class CiInitError(ValueError):
    """The CI template cannot be generated as asked."""


def resolve_version(requested: str | None) -> str:
    """The released ProbeBox version pinned in the template; a development build must name one."""
    if requested is not None:
        candidate = requested.strip()
        if not _RELEASED_VERSION.fullmatch(candidate):
            raise CiInitError(
                "--probebox-version must be a released version such as 1.8.4: digits separated by dots, "
                "with no dev, local or pre-release suffix.")
        return candidate
    if not _RELEASED_VERSION.fullmatch(__version__):
        raise CiInitError(
            f"the installed ProbeBox version '{__version__}' is a development build, so no released version "
            "can be pinned; pass --probebox-version with the released version to pin, such as 1.8.4.")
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
DOC_WHITELIST = ("**/*.md", "docs/**", "LICENSE*")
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
    output = setting("PROBEBOX_OUTPUT") or raw("GITHUB_OUTPUT").strip()
    if output:
        with open(output, "a", encoding="utf-8") as handle:
            handle.write("PROBEBOX_SHOULD_RUN=%s\n" % ("true" if should_run else "false"))
            handle.write("PROBEBOX_REASON=%s\n" % one_line(reason))
            handle.write("PROBEBOX_PATHS_MODE=%s\n" % ("narrowed" if patterns else "default"))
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
    if is_link(target):
        raise CiInitError(f"'{target}' is a symbolic link; init does not write through links.")
    if target.exists() and (not force or not target.is_file()):
        raise CiInitError(f"'{target}' already exists. Review it, or pass --force to replace it.")
    target.parent.mkdir(parents=True, exist_ok=True)
    atomic_write(target, text)
    return target
