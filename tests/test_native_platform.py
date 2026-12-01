"""Native platform behavior: link-safe file access, process trees, command splitting, UTF-8 output.

Most of these run everywhere, so each platform's own continuous integration proves them. The
cases marked for Windows describe behavior only that platform has.
"""

from __future__ import annotations

import asyncio
import gc
import http.server
import io
import json
import os
import subprocess
import sys
import threading
import time
from pathlib import Path

import pytest

from conftest import REPO_ROOT, make_junction, pid_is_alive
from probebox import utils
from probebox.skills import dynamic, dynamic_model
from probebox.skills.inputs import read_artifact
from probebox.targets.base import _split_windows_command_line, split_command_line

_NO_OUTPUT = {"stdin": subprocess.DEVNULL, "stdout": subprocess.DEVNULL, "stderr": subprocess.DEVNULL}
_GRANDCHILD = ("import os,pathlib,sys,time; pathlib.Path(sys.argv[1]).write_text(str(os.getpid())); "
               "time.sleep(60)")
_TREE_PARENT = ("import os,pathlib,subprocess,sys,time\n"
                "root = pathlib.Path(sys.argv[1])\n"
                "subprocess.Popen([sys.executable, '-c', sys.argv[2], str(root / 'grandchild.pid')])\n"
                "(root / 'child.pid').write_text(str(os.getpid()))\n"
                "time.sleep(60)\n")
_DETACHED_PARENT = ("import pathlib,subprocess,sys\n"
                    "root = pathlib.Path(sys.argv[1])\n"
                    "subprocess.Popen([sys.executable, '-c', sys.argv[2], str(root / 'grandchild.pid')],\n"
                    "                 stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,\n"
                    "                 stderr=subprocess.DEVNULL)\n"
                    "print('done', flush=True)\n")


def _await_pid(path: Path) -> int:
    deadline = time.monotonic() + 30
    while time.monotonic() < deadline:
        if path.exists():
            text = path.read_text(encoding="utf-8").strip()
            if text:
                return int(text)
        time.sleep(0.05)
    raise AssertionError(f"{path.name} was never written")


def _wait_until_gone(*pids: int) -> bool:
    deadline = time.monotonic() + 10
    while time.monotonic() < deadline:
        if not any(pid_is_alive(pid) for pid in pids):
            return True
        time.sleep(0.05)
    return False


# --------------------------------------------------------------------------- command line splitting

@pytest.mark.parametrize(("text", "expected"), [
    (r'C:\tools\agent.exe --config C:\Users\me\My Data\a.json "quoted" "C:\path with space\x.py"',
     [r"C:\tools\agent.exe", "--config", r"C:\Users\me\My", r"Data\a.json", "quoted", r"C:\path with space\x.py"]),
    ("a 'b' \"c d\" e", ["a", "'b'", "c d", "e"]),
    ('a "b c"', ["a", "b c"]),
    ('a "" b', ["a", "", "b"]),
    ('""', [""]),
    (r'a "{\"} q', ["a", '{"} q']),
    (r'a\\"b c" d', ["a\\b c", "d"]),
    (r"echo \\server\share", ["echo", r"\\server\share"]),
    ("  a\t b  ", ["a", "b"]),
    # Observed on Windows 10 (Python 3.13) by launching the interpreter with each command line.
    ('"a""b"', ['a"b']),
    ('"He said ""hi"""', ['He said "hi"']),
    ('a\\"b', ['a"b']),
    ('"a b" "c"', ['a b', 'c']),
    ('"a"" "b"', ['a" b']),
    ('"a"""', ['a"']),
    ('"""a"""', ['"a"']),
    ('"a""""b"', ['a""b']),
    ('""""', ['"']),
    ('"a"b"c"', ['abc']),
    ('"a\\"b"', ['a"b']),
    ('"a\\\\"b"', ['a\\b']),
    ('"a\\\\\\"b"', ['a\\"b']),
    ('"a\\"""', ['a""']),
    ('"a\\\\"', ['a\\']),
    ('a"b c"d', ['ab cd']),
    ('"a" "b"', ['a', 'b']),
    ('"a\tb"', ['a\tb']),
])
def test_windows_command_line_rules(text, expected):
    assert _split_windows_command_line(text) == expected


def test_a_quote_pair_inside_a_quoted_argument_is_one_quote():
    """A hand-written command must not lose a quote: `"a""b"` is `a"b`, not `ab`."""
    assert _split_windows_command_line('agent --note "say ""hi"" now"') == ["agent", "--note", 'say "hi" now']


def test_windows_splitting_undoes_what_python_does_to_launch_a_process():
    """The splitter is the inverse of the quoting Python itself applies on Windows."""
    arguments = ["a b", 'c"d', "e\\", "", 'f"g h', r"C:\x\y.exe", "--flag=value with space", "汉字"]
    assert _split_windows_command_line(subprocess.list2cmdline(arguments)) == arguments


def test_string_commands_use_the_rules_of_their_platform():
    if os.name == "nt":
        # Every backslash survives; a POSIX shell would read `\\p` as an escape and lose it.
        assert split_command_line(r"C:\Python\python.exe agent.py {{prompt}}") == [
            r"C:\Python\python.exe", "agent.py", "{{prompt}}"]
    else:
        assert split_command_line("/usr/bin/env agent.py '{{prompt}}'") == [
            "/usr/bin/env", "agent.py", "{{prompt}}"]


# --------------------------------------------------------------------------- link-safe file access

def _skill_tree(root: Path) -> None:
    (root / "scripts").mkdir(parents=True)
    (root / "SKILL.md").write_text("---\nname: sample\n---\n", encoding="utf-8")
    (root / "scripts" / "a.py").write_text("print('synthetic')\n", encoding="utf-8")


def test_hard_links_are_refused_as_input(tmp_path):
    root = tmp_path / "skill"
    _skill_tree(root)
    os.link(root / "SKILL.md", root / "second.md")
    with pytest.raises(ValueError, match="regular, unlinked file"):
        list(read_artifact(root))


@pytest.mark.skipif(os.name != "nt", reason="junctions exist only on Windows")
def test_junctions_are_links_that_are_not_symlinks(tmp_path):
    outside = tmp_path / "outside"
    outside.mkdir()
    root = tmp_path / "skill"
    _skill_tree(root)
    make_junction(root / "linked", outside)
    make_junction(tmp_path / "to-skill", root)
    try:
        with pytest.raises(ValueError, match="link"):
            list(read_artifact(tmp_path / "to-skill"))
        with pytest.raises(ValueError, match="link"):
            list(read_artifact(root))
    finally:
        for junction in (root / "linked", tmp_path / "to-skill"):
            os.rmdir(junction)


@pytest.mark.skipif(os.name != "nt", reason="device names are a Windows path rule")
def test_an_entry_named_like_a_device_is_refused(tmp_path):
    root = tmp_path / "skill"
    _skill_tree(root)
    # Outside the extended-length form, Windows opens the NUL device whatever the directory says.
    with open("\\\\?\\" + str(root / "NUL.txt"), "w") as handle:
        handle.write("an ordinary file")
    with pytest.raises(ValueError, match="unsafe filename"):
        list(read_artifact(root))


# --------------------------------------------------------------------------- process trees

def test_a_timed_out_child_does_not_leave_its_descendants_behind(tmp_path):
    async def scenario():
        proc, tree = await utils.exec_in_tree(
            sys.executable, "-c", _TREE_PARENT, str(tmp_path), _GRANDCHILD,
            **_NO_OUTPUT)
        pids = (await asyncio.to_thread(_await_pid, tmp_path / "child.pid"),
                await asyncio.to_thread(_await_pid, tmp_path / "grandchild.pid"))
        assert tree.alive
        await utils.terminate_process_group(proc, tree)
        assert proc.returncode is not None and not tree.alive
        return pids

    # Asserted at once: termination does not return while anything of the tree still runs.
    assert not any(pid_is_alive(pid) for pid in asyncio.run(scenario()))


def test_what_a_finished_child_left_running_ends_with_its_tree(tmp_path):
    async def scenario():
        proc, tree = await utils.exec_in_tree(
            sys.executable, "-c", _DETACHED_PARENT, str(tmp_path), _GRANDCHILD,
            stdin=asyncio.subprocess.DEVNULL, stdout=asyncio.subprocess.PIPE)
        assert (await proc.communicate())[0].strip() == b"done"
        assert proc.returncode == 0
        grandchild = await asyncio.to_thread(_await_pid, tmp_path / "grandchild.pid")
        # The child has exited; what it started has not, and the tree still accounts for it.
        assert pid_is_alive(grandchild) and tree.alive
        await utils.terminate_process_group(proc, tree)
        assert not tree.alive
        return grandchild

    assert not pid_is_alive(asyncio.run(scenario()))


def test_a_synchronous_child_is_bounded_by_its_tree_too(tmp_path):
    proc, tree = utils.popen_in_tree(
        [sys.executable, "-c", _TREE_PARENT, str(tmp_path), _GRANDCHILD], **_NO_OUTPUT)
    pids = _await_pid(tmp_path / "child.pid"), _await_pid(tmp_path / "grandchild.pid")
    assert all(pid_is_alive(pid) for pid in pids) and tree.alive
    asyncio.run(utils.terminate_process_group(proc, tree))
    assert not any(pid_is_alive(pid) for pid in pids) and not tree.alive


@pytest.mark.skipif(os.name != "nt", reason="POSIX keeps a session alive with whoever is left in it")
def test_a_tree_that_goes_out_of_use_takes_its_processes_with_it(tmp_path):
    """On Windows the job's last handle closes with the tree object, and that ends the job."""
    proc, tree = utils.popen_in_tree(
        [sys.executable, "-c", _TREE_PARENT, str(tmp_path), _GRANDCHILD], **_NO_OUTPUT)
    pids = _await_pid(tmp_path / "child.pid"), _await_pid(tmp_path / "grandchild.pid")
    del tree
    gc.collect()
    try:
        assert _wait_until_gone(*pids)
    finally:
        if proc.poll() is None:
            proc.kill()
        proc.wait()


def test_a_child_whose_tree_cannot_be_prepared_is_never_started(tmp_path, monkeypatch):
    """What a tree needs is made before its process exists, so when that cannot be done there is
    no process at all to be left outside any tree."""

    def refusing() -> None:
        raise OSError("no job could be made")

    started: list[object] = []
    monkeypatch.setattr(utils, "new_tree_job", refusing)
    monkeypatch.setattr(subprocess, "Popen", lambda *args, **kwargs: started.append(args))
    with pytest.raises(OSError, match="no job could be made"):
        utils.popen_in_tree([sys.executable, "-c", "import time; time.sleep(30)"], **_NO_OUTPUT)
    assert started == []


def test_a_child_that_cannot_be_bound_to_its_tree_is_ended_at_once(tmp_path, monkeypatch):
    """A child is created held, and must be bound to its tree before it runs on. A child that
    cannot be bound is ended instead of being left behind, suspended or outside any tree."""
    made: list[subprocess.Popen] = []

    def unbound(proc, job=None):
        made.append(proc)
        raise RuntimeError("unable to contain the child process tree")

    monkeypatch.setattr(utils, "adopt_tree", unbound)
    with pytest.raises(RuntimeError, match="unable to contain"):
        utils.popen_in_tree([sys.executable, "-c", "import time; time.sleep(30)"], **_NO_OUTPUT)
    assert len(made) == 1 and made[0].poll() is not None  # Ended, and reaped, before the error was raised.

    async def scenario():
        with pytest.raises(RuntimeError, match="unable to contain"):
            await utils.exec_in_tree(sys.executable, "-c", "import time; time.sleep(30)",
                                     stdin=asyncio.subprocess.DEVNULL, stdout=asyncio.subprocess.DEVNULL)

    made.clear()
    asyncio.run(scenario())
    assert len(made) == 1 and made[0].returncode is not None


@pytest.mark.skipif(os.name != "nt", reason="a job exists only on Windows")
def test_a_child_that_has_exited_leaves_nothing_running_in_its_tree():
    """A job goes on listing a process that has exited while a handle to it is open. That is not
    a process still running, and must not be reported as one."""
    proc, tree = utils.popen_in_tree([sys.executable, "-c", "import os; os.write(1, b'done')"],
                                     stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
    assert proc.communicate(timeout=30)[0] == b"done"
    assert not tree.alive  # At once, without waiting for anything to notice.


@pytest.mark.skipif(os.name != "nt", reason="a job exists only on Windows")
def test_ending_a_tree_says_when_an_exit_cannot_be_proven(tmp_path, monkeypatch):
    """Every process in the tree is told to end. Whether each one has is another matter, and when
    that cannot be shown in time the answer is False, which the paths that hand a resource on
    refuse to go on with."""
    from probebox import _win32

    def started(name):
        home = tmp_path / name
        home.mkdir()
        proc, tree = utils.popen_in_tree([sys.executable, "-c", _TREE_PARENT, str(home), _GRANDCHILD], **_NO_OUTPUT)
        _await_pid(home / "grandchild.pid")
        return proc, tree

    signalled = _win32._signalled
    monkeypatch.setattr(_win32, "_signalled", lambda handle, timeout_ms: False)  # As if nothing finished exiting.
    # A tree that was already ended is known to be gone from the job's own state, so each way of
    # asking is given a tree that has not been ended before.
    first, first_tree = started("first")
    asked_at = time.monotonic()
    assert first_tree.end(0.3) is False and time.monotonic() - asked_at < 3
    second, second_tree = started("second")
    with pytest.raises(RuntimeError, match="could not confirm that every process started for 'fixture' has exited"):
        asyncio.run(utils.end_tree(second, second_tree, label="fixture", term_timeout=0.1, kill_timeout=0.1))
    monkeypatch.setattr(_win32, "_signalled", signalled)
    # Every process had in fact been told to end; what could not be shown in time was shown since.
    for proc, tree in ((first, first_tree), (second, second_tree)):
        assert asyncio.run(utils.terminate_process_group(proc, tree)) is True and not tree.alive


# --------------------------------------------------------------------------- UTF-8 output

def test_output_streams_become_utf8_whatever_they_were(monkeypatch):
    out_buffer, err_buffer = io.BytesIO(), io.BytesIO()
    monkeypatch.setattr(sys, "stdout", io.TextIOWrapper(out_buffer, encoding="cp1252", write_through=True))
    monkeypatch.setattr(sys, "stderr", io.TextIOWrapper(err_buffer, encoding="ascii", write_through=True))
    from probebox import cli

    cli._write_utf8()
    print("正常业务对照组 ✓")
    print("拒绝", file=sys.stderr)
    assert sys.stdout.encoding.lower() == "utf-8" and sys.stderr.encoding.lower() == "utf-8"
    assert "正常业务对照组 ✓".encode() in out_buffer.getvalue()
    assert "拒绝".encode() in err_buffer.getvalue()


def test_the_cli_survives_a_hostile_output_encoding(tmp_path):
    """cp1252 is what a Windows pipe defaults to on an English system; it has no Chinese in it."""
    env = {key: value for key, value in os.environ.items() if key != "PYTHONUTF8"}
    env["PYTHONIOENCODING"] = "cp1252"
    completed = subprocess.run(
        [sys.executable, "-m", "probebox.cli", "scan", "--no-dotenv",
         "--config", str(REPO_ROOT / "examples" / "scan.demo-mock.yaml"),
         "--results-dir", str(tmp_path / "results"), "--probe-dir", str(tmp_path / "probe")],
        capture_output=True, env=env, check=False, timeout=300)
    assert completed.returncode == 0, completed.stderr.decode("utf-8", "replace")[-1500:]
    # The suite's non-ASCII labels came out, as UTF-8 whatever the stream claimed to be.
    text = completed.stdout.decode("utf-8")
    assert any(ord(character) > 127 for character in text)


# --------------------------------------------------------------------------- model worker

class _Answer(http.server.BaseHTTPRequestHandler):
    def do_POST(self):
        # Drain the request body before answering so closing the socket never resets a split write.
        length = int(self.headers.get("Content-Length", "0"))
        if length:
            self.rfile.read(length)
        body = json.dumps({"choices": [{"message": {"role": "assistant", "content": "Synthetic summary."},
                                        "finish_reason": "stop"}]}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, format, *args):
        pass


def test_model_worker_reaches_the_endpoint_with_only_the_environment_it_is_given():
    server = http.server.HTTPServer(("127.0.0.1", 0), _Answer)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        message = dynamic._chat([], [], model="fixture", base_url=f"http://127.0.0.1:{server.server_address[1]}",
                                api_key="synthetic-key", timeout=30)
        assert message["content"] == "Synthetic summary." and message["_finish_reason"] == "stop"
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)


@pytest.mark.parametrize("source", ["pythonpath", "user-site"])
def test_model_worker_imports_from_explicit_install_paths(tmp_path, monkeypatch, source):
    installed = tmp_path / "installed"
    installed.mkdir()
    (installed / "worker_fixture_dependency.py").write_text("VALUE = 'fixture'\n", encoding="utf-8")
    (tmp_path / "model_worker.py").write_text(
        "import os\nfrom worker_fixture_dependency import VALUE\n"
        "assert 'WORKER_AMBIENT_SENTINEL' not in os.environ\nprint(VALUE)\n", encoding="utf-8",
    )
    monkeypatch.setattr(dynamic_model, "__file__", str(tmp_path / "dynamic_model.py"))
    monkeypatch.syspath_prepend(str(installed))
    monkeypatch.setenv("WORKER_AMBIENT_SENTINEL", "present")
    if source == "pythonpath":
        monkeypatch.setenv("PYTHONPATH", str(installed))
    else:
        monkeypatch.delenv("PYTHONPATH", raising=False)
        monkeypatch.setattr(dynamic_model.site, "ENABLE_USER_SITE", True)
        monkeypatch.setattr(dynamic_model.site, "getusersitepackages", lambda: str(installed))
    result = subprocess.run(dynamic_model._worker_command(), env=dynamic_model._worker_environment("fixture"),
                            cwd=tmp_path, capture_output=True, check=True, timeout=10)
    assert result.stdout.strip() == b"fixture"


@pytest.mark.skipif(os.name != "nt", reason="describes the Windows worker environment")
def test_windows_worker_gets_system_directories_and_nothing_else(monkeypatch):
    monkeypatch.setenv("SystemRoot", r"C:\Windows")
    monkeypatch.setenv("SystemDrive", "D:")
    monkeypatch.setenv("USERPROFILE", r"C:\Users\someone")
    monkeypatch.setenv("PATH", r"C:\tools;C:\Windows\System32")
    assert dynamic_model._worker_environment("synthetic-key") == {
        "PATH": r"C:\Windows\System32", "SystemRoot": r"C:\Windows", "SystemDrive": "D:",
        "LLM_API_KEY": "synthetic-key"}


def test_control_channel_reports_eof_and_keeps_events_in_one_read_together():
    script = ("import sys; sys.stdin.readline(); "
              "sys.stdout.write('{\"type\":\"a\"}\\n{\"type\":\"b\"}\\n'); sys.stdout.flush()")
    process = subprocess.Popen([sys.executable, "-I", "-c", script], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                               stderr=subprocess.DEVNULL)
    channel = dynamic._ControlChannel(process, time.monotonic() + 30)
    try:
        channel.send({"type": "start"})
        assert json.loads(channel.receive()) == {"type": "a"}
        assert json.loads(channel.receive()) == {"type": "b"}
        with pytest.raises(ValueError, match="without a completion record"):
            channel.receive()
    finally:
        channel.close()
    assert process.wait(timeout=10) == 0


def test_windows_splitting_is_the_inverse_of_python_quoting_for_every_short_argument():
    """Every argument over space, quote and backslash, alone and in pairs: what Python writes to
    launch a process must read back as what was meant."""
    import itertools

    alphabet = "a \"\\"
    singles = ["".join(chars) for size in range(4) for chars in itertools.product(alphabet, repeat=size)]
    for argument in singles:
        assert _split_windows_command_line(subprocess.list2cmdline([argument])) == [argument], argument
    for first, second in itertools.product(singles, repeat=2):
        arguments = [first, second]
        assert _split_windows_command_line(subprocess.list2cmdline(arguments)) == arguments, arguments


@pytest.mark.skipif(os.name == "nt", reason="POSIX FIFO")
def test_skill_refuses_fifo_before_opening_it(tmp_path):
    _skill_tree(tmp_path)
    os.mkfifo(tmp_path / "pipe.txt")
    with pytest.raises(ValueError, match="special files"):
        list(read_artifact(tmp_path))


@pytest.mark.skipif(os.name != "nt", reason="Windows Job retry and unconfirmed release check")
def test_windows_process_tree_failed_end_keeps_job_for_retry_and_released_unconfirmed_returns_false(monkeypatch):
    """P1-5: When end_job returns False, terminate_process_group must NOT release the Job so a
    retry still talks to the live Job; a tree released without confirmed exit returns False."""
    from probebox import _win32

    proc, tree = utils.popen_in_tree([sys.executable, "-c", "import time; time.sleep(60)"], **_NO_OUTPUT)
    try:
        calls = 0
        real_end = _win32.end_job

        def fail_once(job, timeout_ms):
            nonlocal calls
            calls += 1
            return False if calls == 1 else real_end(job, timeout_ms)

        monkeypatch.setattr(_win32, "end_job", fail_once)
        first = asyncio.run(utils.terminate_process_group(None, tree, term_timeout=0.05, kill_timeout=0.05))
        assert first is False and tree._job and tree._job[0]  # Job kept alive for retry!
        second = asyncio.run(utils.terminate_process_group(proc, tree, term_timeout=2.0, kill_timeout=2.0))
        assert second is True and calls == 2

        # Separate tree released without ever proving exit: end() must return False, not True.
        proc2, tree2 = utils.popen_in_tree([sys.executable, "-c", "import time; time.sleep(60)"], **_NO_OUTPUT)
        try:
            tree2.release()
            assert tree2.end(0.1) is False and tree2.alive is True
        finally:
            proc2.kill()
            proc2.wait(timeout=5)
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait(timeout=5)
        tree.release()


def test_explicit_cli_inputs_accept_a_parent_directory_alias(tmp_path, monkeypatch):
    home = tmp_path / "home"
    home.mkdir()
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("USERPROFILE", str(home))
    actual = tmp_path / "actual"
    actual.mkdir()
    alias = tmp_path / "alias"
    if os.name == "nt":
        make_junction(alias, actual)
    else:
        alias.symlink_to(actual, target_is_directory=True)
    skill = actual / "skill"
    skill.mkdir()
    (skill / "SKILL.md").write_text("---\nname: sample\n---\n", encoding="utf-8")
    report = actual / "discovery.json"
    commands = [
        ("discover", "--no-home", "--directory", str(actual), "--output", str(report)),
        ("scan-skill", str(alias / skill.name)),
        ("init", "--output", str(actual / "scan.yaml"), "--target", "http://127.0.0.1:8000/chat",
         "--from-discovery", str(alias / report.name)),
        ("probe-mcp", "--probe-dir", str(alias / "probe")),
    ]
    for args in commands:
        result = subprocess.run([sys.executable, "-m", "probebox.cli", *args], cwd=actual, input="",
                                capture_output=True, encoding="utf-8", timeout=20, check=False)
        assert result.returncode == 0, (args, result.stderr)
    assert (actual / "probe" / ".probebox_probe_dir").is_file()


def test_probe_dir_concurrent_startup_allows_peer_files(tmp_path):
    from probebox.probes.probe_state import PROBE_OWNER_MARKER, ensure_probe_dir_owned

    probe_dir = tmp_path / "concurrent-probe"
    errors: list[BaseException] = []
    barrier = threading.Barrier(4)

    def worker(idx: int) -> None:
        try:
            barrier.wait(timeout=5)
            resolved = ensure_probe_dir_owned(probe_dir)
            # Immediately write a legitimate probe state file once owned, reproducing real startup.
            (resolved / f"peer_{idx}.tmp").write_text("ok", encoding="utf-8")
        except BaseException as exc:
            errors.append(exc)

    threads = [threading.Thread(target=worker, args=(i,)) for i in range(4)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=15)
    assert not errors, errors
    marker = json.loads((probe_dir / PROBE_OWNER_MARKER).read_text(encoding="utf-8"))
    assert marker.get("owner") == "probebox" and marker.get("state", "owned") == "owned"


@pytest.mark.skipif(os.name == "nt", reason="POSIX group-writable mode check")
def test_posix_group_writable_probe_dir_is_refused_while_private_0700_is_accepted(tmp_path):
    """B2: On POSIX, a group-writable directory (0o770) is refused as shared; a 0o700 directory passes."""
    from probebox.probes.probe_state import ensure_probe_dir_owned

    group_shared = tmp_path / "group-shared"
    group_shared.mkdir()
    os.chmod(group_shared, 0o770)
    try:
        with pytest.raises(RuntimeError, match="writable by other accounts"):
            ensure_probe_dir_owned(group_shared)
    finally:
        os.chmod(group_shared, 0o700)

    private = tmp_path / "private-0700"
    private.mkdir()
    os.chmod(private, 0o700)
    assert ensure_probe_dir_owned(private) == private.resolve()
