#!/usr/bin/env python3
"""Publish a ProbeBox CI summary as a GitHub Job Summary and a sticky pull-request comment.

Standard library only, so it runs with `python -I` next to an installed ProbeBox wheel. The summary
is appended to `$GITHUB_STEP_SUMMARY`; on a `pull_request` event the same text is posted as a comment,
updating the existing ProbeBox comment for the command in place when one is found. A missing token,
a fork pull request, a missing permission or a network failure only prints a `::warning::` and exits
0: this script never changes the ProbeBox exit code, and the token is never written to the log.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

MAX_COMMENT_CHARS = 65_000
MARKER_PREFIX = "probebox-ci-comment:"
DEFAULT_API_URL = "https://api.github.com"
COMMANDS = ("discover", "scan-skill", "scan-mcp", "scan", "compare", "check-target")
_REPOSITORY = re.compile(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+\Z")
_COMMAND = re.compile(r"[a-z0-9][a-z0-9-]{0,31}\Z")
_EXIT_CODE = re.compile(r"\d{1,3}\Z")
_STEP_OUTCOMES = frozenset({"success", "failure", "cancelled", "skipped"})


def marker_for(command: str) -> str:
    return f"<!-- {MARKER_PREFIX}{command} -->"


def warning(message: str) -> None:
    print(f"::warning::{message}", flush=True)


def _bounded(text: str, limit: int) -> str:
    text = text.strip("\n")
    if len(text) <= limit:
        return text
    notice = f"\n\n> Comment truncated at {limit} characters; see the workflow logs or artifacts for the summary."
    cut = text.rfind("\n", 0, limit - len(notice) + 1)
    kept = text[:cut] if cut > 0 else text[: max(limit - len(notice), 0)]
    return kept.rstrip() + notice


def _with_exit_code(text: str, exit_code: str) -> str:
    code = exit_code.strip()
    return text.rstrip("\n") + f"\n\n_ProbeBox CLI exit code: `{code}`._\n" if _EXIT_CODE.fullmatch(code) else text


def fallback_summary(command: str, exit_code: str, outcome: str = "") -> str:
    """The minimal summary for an invocation that left no summary file: an older probebox-version, a
    refused command, a step that never ran (the step's own outcome says which), or no renderer."""
    code = exit_code.strip()
    state = outcome.strip() if outcome.strip() in _STEP_OUTCOMES else ""
    if _EXIT_CODE.fullmatch(code):
        result = f"`probebox {command}` exited with code `{code}`" + (f" (step outcome: `{state}`)" if state else "") + "."
    elif state == "skipped":
        result = f"`probebox {command}` did not run (step outcome: `skipped`)."
    elif state == "failure":
        result = f"`probebox {command}` was refused or failed before it started (step outcome: `failure`)."
    elif state:
        result = f"`probebox {command}` did not produce a summary (step outcome: `{state}`)."
    else:
        result = f"`probebox {command}` exited with code `unknown`."
    return "\n".join([
        marker_for(command),
        f"## ProbeBox {command} summary",
        "",
        f"- **Result:** {result}",
        "- No CI summary file was written (an older ProbeBox version, a refused command, or a command without a summary renderer).",
        "",
    ])


def load_summary(path: str, command: str, exit_code: str, outcome: str = "") -> str:
    if path:
        try:
            text = Path(path).read_text(encoding="utf-8")
        except OSError:
            text = ""
        if text.strip():
            body = text if marker_for(command) in text else f"{marker_for(command)}\n{text}"
            return _bounded(_with_exit_code(body, exit_code), MAX_COMMENT_CHARS)
    return _bounded(fallback_summary(command, exit_code, outcome), MAX_COMMENT_CHARS)


class _Api:
    """The two GitHub REST calls a sticky comment needs, with the token only in the request header."""

    def __init__(self, base_url: str, token: str, *, timeout: float = 20.0) -> None:
        self.base_url = base_url.rstrip("/")
        self._token = token
        self.timeout = timeout

    def request(self, method: str, path: str, payload: Any = None) -> tuple[Any, str]:
        data = None if payload is None else json.dumps(payload).encode("utf-8")
        headers = {
            "Accept": "application/vnd.github+json",
            "Authorization": f"Bearer {self._token}",
            "User-Agent": "probebox-ci-comment",
            "X-GitHub-Api-Version": "2022-11-28",
        }
        if data is not None:
            headers["Content-Type"] = "application/json"
        request = urllib.request.Request(self.base_url + path, data=data, method=method, headers=headers)
        with urllib.request.urlopen(request, timeout=self.timeout) as response:
            body = response.read()
            link = response.headers.get("Link") or ""
        return (json.loads(body.decode("utf-8")) if body else None), link


DEFAULT_TOKEN_LOGIN = "github-actions[bot]"


def _viewer_login(api: _Api) -> str | None:
    """The login the token posts as, when the API tells a user token; a bot/installation token gets 403."""
    try:
        user, _ = api.request("GET", "/user")
    except (urllib.error.URLError, OSError, ValueError):
        return None
    login = user.get("login") if isinstance(user, dict) else None
    return login if isinstance(login, str) and login else None


def _publisher_login(api: _Api, default_token: bool) -> str | None:
    """The login this run publishes as. The workflow's default github.token is an installation token
    that posts as `github-actions[bot]` and cannot read `/user`; a custom token is never assumed to be
    that bot, so without a confirmed login from `/user` there is no identity to update comments with."""
    return DEFAULT_TOKEN_LOGIN if default_token else _viewer_login(api)


def _is_own_comment(item: Any, marker: str, login: str) -> bool:
    """Whether `item` is a summary comment this publisher wrote: the marker alone on its first line,
    written by the confirmed publishing login."""
    if not isinstance(item, dict) or not isinstance(item.get("id"), int):
        return False
    if str(item.get("body") or "").split("\n", 1)[0].strip() != marker:
        return False
    user = item.get("user") if isinstance(item.get("user"), dict) else {}
    return str(user.get("login") or "") == login


def find_comment(api: _Api, repository: str, number: int, marker: str, login: str, *, max_pages: int = 20) -> int | None:
    """The id of the first comment of the pull request that is this publisher's own summary comment
    for `marker`, across all pages. A quoted marker or another author's comment is skipped."""
    for page in range(1, max_pages + 1):
        items, link = api.request(
            "GET", f"/repos/{repository}/issues/{number}/comments?per_page=100&page={page}"
        )
        if not isinstance(items, list):
            return None
        for item in items:
            if _is_own_comment(item, marker, login):
                return item["id"]
        if len(items) < 100 and 'rel="next"' not in link:
            return None
    return None


def upsert_comment(api: _Api, repository: str, number: int, command: str, body: str, *,
                   default_token: bool = False) -> str:
    """Create or update the sticky comment; returns `created` or `updated`. A custom token whose
    publishing identity cannot be confirmed only creates a comment: it never patches someone else's."""
    marker = marker_for(command)
    if marker not in body:
        body = f"{marker}\n{body}"
    body = _bounded(body, MAX_COMMENT_CHARS)
    login = _publisher_login(api, default_token)
    if login is None:
        warning("could not confirm which account the custom token posts as; posting a new sticky comment"
                " instead of updating an existing one.")
        comment_id = None
    else:
        comment_id = find_comment(api, repository, number, marker, login)
    if comment_id is None:
        api.request("POST", f"/repos/{repository}/issues/{number}/comments", {"body": body})
        return "created"
    api.request("PATCH", f"/repos/{repository}/issues/comments/{comment_id}", {"body": body})
    return "updated"


def write_step_summary(text: str, path: str) -> bool:
    if not path:
        return False
    try:
        Path(path).parent.mkdir(parents=True, exist_ok=True)
        with open(path, "a", encoding="utf-8") as handle:
            handle.write(text.rstrip() + "\n")
        return True
    except OSError as error:
        warning(f"could not write the job summary ({type(error).__name__}).")
        return False


def _truthy(value: str | None) -> bool:
    return (value or "").strip().lower() in ("1", "true", "yes", "on")


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Write the ProbeBox Job Summary and sticky PR comment.")
    parser.add_argument("--summary-file", default=None, help="CI summary Markdown file (default: $PROBEBOX_SUMMARY_FILE)")
    parser.add_argument("--command", default=None, help="ProbeBox command (default: $PROBEBOX_COMMAND)")
    parser.add_argument("--exit-code", default=None, help="ProbeBox exit code shown in the published summary")
    parser.add_argument("--step-outcome", default=None,
                        help="Outcome of the run step for the fallback summary (default: $PROBEBOX_STEP_OUTCOME)")
    parser.add_argument("--repository", default=None, help="owner/name (default: $GITHUB_REPOSITORY)")
    parser.add_argument("--pr-number", default=None, help="Pull request number (default: $PROBEBOX_PR_NUMBER)")
    parser.add_argument("--token", default=None, help="GitHub token (default: $GITHUB_TOKEN); never logged")
    parser.add_argument("--default-token", action="store_true", default=None,
                        help="The token is the workflow's github.token, which posts as github-actions[bot]"
                             " (default: $PROBEBOX_DEFAULT_GITHUB_TOKEN)")
    parser.add_argument("--api-url", default=None, help="GitHub API base URL (default: $GITHUB_API_URL)")
    parser.add_argument("--event-name", default=None, help="Workflow event name (default: $GITHUB_EVENT_NAME)")
    parser.add_argument("--step-summary", default=None, help="Job summary file (default: $GITHUB_STEP_SUMMARY)")
    parser.add_argument("--from-fork", action="store_true", default=None, help="Pull request comes from a fork")
    parser.add_argument("--disable-comment", action="store_true", default=None, help="Write no PR comment")
    parser.add_argument("--timeout", type=float, default=20.0, help="HTTP timeout in seconds (default: 20)")
    return parser


def _setting(explicit: Any, env_name: str, default: str = "") -> str:
    if explicit is not None:
        return str(explicit)
    return os.environ.get(env_name, default)


def main(argv: list[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    command = _setting(args.command, "PROBEBOX_COMMAND", "scan").strip().lower() or "scan"
    if command == "run":
        command = "scan"
    if not _COMMAND.fullmatch(command):
        command = "probebox"
    exit_code = _setting(args.exit_code, "PROBEBOX_EXIT_CODE", "0")
    step_outcome = _setting(args.step_outcome, "PROBEBOX_STEP_OUTCOME", "")
    summary_file = _setting(args.summary_file, "PROBEBOX_SUMMARY_FILE", "")
    step_summary = _setting(args.step_summary, "GITHUB_STEP_SUMMARY", "")
    summary = load_summary(summary_file, command, exit_code, step_outcome)
    write_step_summary(summary, step_summary)

    disabled = args.disable_comment if args.disable_comment is not None else _truthy(os.environ.get("PROBEBOX_DISABLE_COMMENT"))
    if disabled:
        return 0
    event = args.event_name if args.event_name is not None else (
        os.environ.get("PROBEBOX_EVENT_NAME") or os.environ.get("GITHUB_EVENT_NAME", "")
    )
    event = event.strip()
    if event != "pull_request":
        return 0
    from_fork = args.from_fork if args.from_fork is not None else _truthy(os.environ.get("PROBEBOX_PR_FROM_FORK"))
    if from_fork:
        warning("the pull request comes from a fork; the sticky comment is skipped (the Job Summary was written).")
        return 0
    number_text = _setting(args.pr_number, "PROBEBOX_PR_NUMBER", "").strip()
    if not re.fullmatch(r"\d{1,20}", number_text):
        warning("no pull request number is available; the sticky comment is skipped.")
        return 0
    token = _setting(args.token, "GITHUB_TOKEN", "").strip()
    if not token:
        warning("no github-token is available; the sticky comment is skipped.")
        return 0
    repository = _setting(args.repository, "GITHUB_REPOSITORY", "").strip()
    if not _REPOSITORY.fullmatch(repository) or repository.startswith(".") or "/." in repository:
        warning("no valid repository (owner/name) is available; the sticky comment is skipped.")
        return 0
    api_url = _setting(args.api_url, "GITHUB_API_URL", DEFAULT_API_URL)
    default_token = (args.default_token if args.default_token is not None
                     else _truthy(os.environ.get("PROBEBOX_DEFAULT_GITHUB_TOKEN")))
    try:
        api = _Api(api_url, token, timeout=args.timeout)
        action = upsert_comment(api, repository, int(number_text), command, summary, default_token=default_token)
    except urllib.error.HTTPError as error:
        warning(f"could not publish the sticky comment (HTTP {error.code}).")
    except (urllib.error.URLError, OSError, ValueError, TimeoutError) as error:
        warning(f"could not publish the sticky comment ({type(error).__name__}).")
    else:
        print(f"Sticky comment {action} for pull request #{number_text}.", flush=True)
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except SystemExit:
        raise
    except Exception as error:  # A comment problem never overrides the ProbeBox exit code.
        warning(f"the sticky comment step failed ({type(error).__name__}).")
        sys.exit(0)
