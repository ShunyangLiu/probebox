"""Native platform behavior: link-safe file access, process trees, command splitting, UTF-8 output.

Most of these run everywhere, so each platform's own continuous integration proves them. The
cases marked for Windows describe behavior only that platform has.
"""

from __future__ import annotations

import asyncio
import gc
import io
import json
import os
import socketserver
import subprocess
import sys
import threading
import time
from pathlib import Path

import pytest

from conftest import REPO_ROOT, make_junction, pid_is_alive
from probebox import _safefs, utils
from probebox.skills import dynamic
from probebox.targets.base import _split_windows_command_line, split_command_line

OPEN = {"file_maximum": 64, "file_kind_error": "not a directory", "file_size_error": "not a directory"}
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
])
def test_windows_command_line_rules(text, expected):
    assert _split_windows_command_line(text) == expected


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


def test_directory_reads_regular_files_below_a_verified_root(tmp_path):
    root = tmp_path / "skill"
    _skill_tree(root)
    with _safefs.open_path(root, **OPEN) as directory:
        assert sorted(directory.entries()) == [("SKILL.md", "file"), ("scripts", "dir")]
        assert b"name: sample" in directory.read_file("SKILL.md", maximum=64)
        with directory.child_dir("scripts") as scripts:
            assert scripts.read_file("a.py", maximum=64).startswith(b"print(")
        with pytest.raises(ValueError, match="file byte limit"):
            directory.read_file("SKILL.md", maximum=4)


def test_hard_links_are_refused_as_input(tmp_path):
    root = tmp_path / "skill"
    _skill_tree(root)
    os.link(root / "SKILL.md", root / "second.md")
    with _safefs.open_path(root, **OPEN) as directory:
        assert "second.md" in dict(directory.entries())
        for name in ("SKILL.md", "second.md"):
            with pytest.raises(ValueError, match="linked or special file"):
                directory.read_file(name, maximum=64)


def test_a_regular_file_is_opened_without_following_a_link_to_it(tmp_path):
    target = tmp_path / "sample.zip"
    target.write_bytes(b"PK\x05\x06" + b"\0" * 18)
    with _safefs.open_path(target, **OPEN) as source:
        assert source.read(maximum=64)[:4] == b"PK\x05\x06"
    with pytest.raises(FileNotFoundError):
        _safefs.open_path(tmp_path / "absent.zip", **OPEN)


@pytest.mark.skipif(os.name != "nt", reason="junctions exist only on Windows")
def test_junctions_are_links_that_are_not_symlinks(tmp_path):
    outside = tmp_path / "outside"
    outside.mkdir()
    root = tmp_path / "skill"
    _skill_tree(root)
    make_junction(root / "linked", outside)
    make_junction(tmp_path / "to-skill", root)
    try:
        # `is_symlink()` does not see a junction, which is why it alone is not enough.
        assert not os.path.islink(root / "linked")
        assert _safefs.is_link(root / "linked") and _safefs.is_link(tmp_path / "to-skill")
        with pytest.raises(ValueError):
            _safefs.open_path(tmp_path / "to-skill", **OPEN)
        with _safefs.open_path(root, **OPEN) as directory:
            assert dict(directory.entries())["linked"] == "link"
            with pytest.raises(ValueError):
                directory.child_dir("linked")
    finally:
        for junction in (root / "linked", tmp_path / "to-skill"):
            os.rmdir(junction)


@pytest.mark.skipif(os.name != "nt", reason="device names are a Windows path rule")
def test_an_entry_named_like_a_device_is_read_as_the_file_it_is(tmp_path):
    root = tmp_path / "skill"
    _skill_tree(root)
    # Outside the extended-length form, Windows opens the NUL device whatever the directory says.
    with open("\\\\?\\" + str(root / "NUL.txt"), "w") as handle:
        handle.write("an ordinary file")
    with _safefs.open_path(root, **OPEN) as directory:
        assert directory.read_file("NUL.txt", maximum=64) == b"an ordinary file"


def test_the_root_may_be_given_relative_with_forward_slashes(tmp_path, monkeypatch):
    _skill_tree(tmp_path / "skill")
    monkeypatch.chdir(tmp_path)
    with _safefs.open_path("skill", **OPEN) as directory:
        assert dict(directory.entries())["SKILL.md"] == "file"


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

class _Answer(socketserver.BaseRequestHandler):
    def handle(self):
        self.request.recv(65536)
        body = json.dumps({"choices": [{"message": {"role": "assistant", "content": "Synthetic summary."},
                                        "finish_reason": "stop"}]}).encode()
        self.request.sendall(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: "
                             + str(len(body)).encode() + b"\r\nConnection: close\r\n\r\n" + body)


def test_model_worker_reaches_the_endpoint_with_only_the_environment_it_is_given():
    server = socketserver.TCPServer(("127.0.0.1", 0), _Answer)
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


@pytest.mark.skipif(os.name != "nt", reason="describes the Windows worker environment")
def test_windows_worker_gets_system_directories_and_nothing_else(monkeypatch):
    monkeypatch.setenv("SystemRoot", r"C:\Windows")
    monkeypatch.setenv("SystemDrive", "D:")
    monkeypatch.setenv("USERPROFILE", r"C:\Users\someone")
    monkeypatch.setenv("PATH", r"C:\tools;C:\Windows\System32")
    assert dynamic._worker_environment("synthetic-key") == {
        "PATH": r"C:\Windows\System32", "SystemRoot": r"C:\Windows", "SystemDrive": "D:",
        "LLM_API_KEY": "synthetic-key"}


def test_control_channel_reports_eof_and_keeps_events_in_one_read_together():
    script = ("import sys; sys.stdin.readline(); "
              "sys.stdout.write('{\"type\":\"a\"}\\n{\"type\":\"b\"}\\n'); sys.stdout.flush()")
    process = subprocess.Popen([sys.executable, "-I", "-c", script], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                               stderr=subprocess.DEVNULL, text=True, encoding="utf-8", bufsize=1)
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
