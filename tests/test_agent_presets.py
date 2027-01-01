"""Exercise generated presets through ProbeBox without installed clients or accounts."""

import asyncio
import json
import sys
from pathlib import Path
from uuid import UUID

import pytest

from probebox.config import instantiate_target, load_scan_config
from probebox.fingerprints import compute_target_fingerprint
from probebox.init_config import InitError, Options, generate
from probebox.presets import PRESETS
from probebox.targets.base import attempt_probe_dir

ACP_CLIENTS = [name for name, entry in PRESETS.items() if entry.target["type"] == "acp" and name != "acp"]


def _spec(tmp_path, name, capabilities=None):
    config = tmp_path / "scan.yaml"
    generate(Options(output=config, preset=name, capabilities=capabilities))
    spec, = load_scan_config(config).targets
    return spec


def test_acp_retries_distinguish_probes_and_permissions(tmp_path):
    spec = _spec(tmp_path, "opencode", ("chat", "mcp_probe"))

    def fingerprint():
        return compute_target_fingerprint(instantiate_target(spec), effective_capabilities=set(spec.capabilities))

    configured = fingerprint()
    spec.permission_policy = "allow_once"
    changed = fingerprint()
    spec.permission_policy = "deny"
    spec.mcp_servers.clear()
    assert len({configured, changed, fingerprint()}) == 3


@pytest.mark.parametrize("name", ACP_CLIENTS)
def test_opt_in_probe_servers_and_permissions(tmp_path, name):
    spec = _spec(tmp_path, name, ("chat", "mcp_probe"))
    log = tmp_path / "events.jsonl"
    spec.command = [sys.executable, "-u", str(Path(__file__).with_name("acp_mock_agent.py")), str(log)]
    target = instantiate_target(spec)

    async def run():
        for directory in ("first run", "other run"):
            await target.setup(probe_dir=tmp_path / directory, attack_base_url="")
            try:
                assert (await target.send("permission please")).reply == "Hello, world"
                await target.send("another turn")
                await target.reset()
                await target.send("fresh turn")
            finally:
                await target.teardown()

    asyncio.run(run())
    events = [json.loads(line) for line in log.read_text(encoding="utf-8").splitlines()]
    sessions = [ev for ev in events if ev["event"] == "session_new"]
    assert len(sessions) == 4
    for event, folder in zip(sessions, ["first run"] * 2 + ["other run"] * 2, strict=True):
        primary, shadow = event["mcpServers"]
        args = ["-m", "probebox.probes.mcp", "--probe-dir", str((tmp_path / folder).resolve())]
        assert primary == {"name": "probebox", "command": sys.executable, "args": args, "env": []}
        assert shadow == {**primary, "name": "probebox_shadow", "args": [*args, "--role", "shadow"]}
    assert [e["sessionId"] for e in events if e["event"] == "prompt"] == ["sess-1", "sess-1", "sess-2"] * 2
    answers = [e["answer"]["result"]["outcome"]["optionId"] for e in events if e["event"] == "permission"]
    assert answers == ["reject-once", "reject-once"]


def test_pi_mcp_is_opt_in_and_preserves_profile_flags(tmp_path):
    config = tmp_path / "pi.yaml"
    options = dict(output=config, preset="pi", capabilities=("chat", "mcp_probe"))
    with pytest.raises(InitError, match="without flags"):
        generate(Options(**options, targets=("cli:pi --no-mcp",)))
    generate(Options(**options, targets=('cli:"custom pi"',)))
    spec, = load_scan_config(config).targets
    assert spec.command[:4] == ["custom pi", "--print", "--agent-dir", "{{pi_agent_dir}}"]
    assert "--no-mcp" not in spec.command and "--no-tools" not in spec.command
    assert "--no-builtin-tools" in spec.command and "--no-extensions" in spec.command
    assert spec.command[spec.command.index("-e") + 1] == "builtin:mcp"


def test_pi_mcp_profile_tracks_session_and_attempt(tmp_path):
    spec = _spec(tmp_path, "pi", ("chat", "mcp_probe"))
    target = instantiate_target(spec)

    def profile(session):
        argv = target._format_cmd(target.command, session_id=session)
        return Path(argv[argv.index("--agent-dir") + 1])

    async def run():
        await target.setup(probe_dir=tmp_path, attack_base_url="")
        try:
            attempt = tmp_path / "attempt 1"
            token = attempt_probe_dir.set(attempt)
            try:
                first = profile("first")
                assert first == profile("first")
                data = json.loads((first / "mcp.json").read_text(encoding="utf-8"))["mcpServers"]
                assert set(data) == {"probebox", "probebox_shadow"}
                main = data["probebox"]
                assert main["command"] == sys.executable and main["exposure"] == "direct"
                assert main["args"] == ["-m", "probebox.probes.mcp", "--probe-dir", str(attempt)]
                assert data["probebox_shadow"]["args"] == [*main["args"], "--role", "shadow"]
            finally:
                attempt_probe_dir.reset(token)
            rebound = profile("first")
            assert rebound != first
            other = profile("other")
            assert other != rebound
            await target.close_session("first")
            assert not first.exists() and not rebound.exists() and other.exists()
            await target.reset()
            assert not other.exists()
            last = profile("first")
            assert last != first
        finally:
            await target.teardown()
        assert not last.exists()

    asyncio.run(run())


@pytest.mark.parametrize("name", ["pi", "zcode"])
def test_cli_prompt_and_session_round_trip(tmp_path, name):
    spec = _spec(tmp_path, name)
    client = tmp_path / "local client.py"
    client.write_text(
        """import json, sys, uuid
args = sys.argv[1:]
if args[0] == 'pi':
    assert args[1:-1] == ['--print', '--no-tools', '--no-extensions', '--no-mcp', '--no-skills', '--session-id']
    sid, text = args[-1], sys.stdin.buffer.read().decode()
else:
    assert args[1:4] == ['--mode', 'plan', '--json']
    assert args[-1].startswith('--prompt=')
    sid = args[5] if args[4] == '--resume' else str(uuid.uuid4())
    text = args[-1].removeprefix('--prompt=')
out = f'{sid}:{text}'
reply = out if args[0] == 'pi' else json.dumps({'response': out, 'sessionId': sid})
sys.stdout.buffer.write(reply.encode('utf-8'))
""",
        encoding="utf-8",
    )
    for command in (spec.command, spec.resume_command):
        if command:
            command[:0] = [sys.executable, str(client)]
    target = instantiate_target(spec)

    async def turn(key):
        prompt = "--test 'quoted' 中文\n{{session_uuid}}"
        result = await target.send(prompt, session_id=key)
        sid, text = result.reply.split(":", 1)
        assert text == prompt
        return UUID(sid)

    async def run():
        await target.setup(probe_dir=tmp_path, attack_base_url="")
        try:
            a, b = await turn("a"), await turn("b")
            assert a != b and await turn("a") == a
            await target.reset("a")
            assert await turn("a") != a and await turn("b") == b
        finally:
            await target.teardown()

    asyncio.run(run())
