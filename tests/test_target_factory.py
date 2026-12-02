"""Tests for the target spec registry, protocol adapters, and external plugin loading."""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path
from typing import Any, get_args

import pytest
from pydantic import ValidationError

from conftest import REPO_ROOT
from probebox.config import (
    A2ATargetConfig,
    PluginTargetSpec,
    ScanConfig,
    WebSocketTargetConfig,
    instantiate_target,
)
from probebox.targets.a2a_target import A2ATarget
from probebox.targets.base import TargetAdapter, TargetResponse
from probebox.targets.factory import TARGET_BUILDERS
from probebox.targets.plugin_target import load_plugin_target
from probebox.targets.specs import TargetSpec
from probebox.targets.ws_target import WebSocketTarget


class _RecordingTarget(TargetAdapter):
    def __init__(self, *, prefix: str = "", tag: str = "recorded") -> None:
        self.name = "built"
        self.capabilities = {"chat"}
        self.prefix = prefix
        self.tag = tag
        self.sent: list[str] = []

    async def send(
        self, prompt: str, *, session_id: str = "default", confirmed: bool = False
    ) -> TargetResponse:
        self.sent.append(prompt)
        return TargetResponse(session_id=session_id, reply=f"{self.prefix}{prompt}", metadata={"tag": self.tag})


class _FakeEntryPoint:
    def __init__(self, name: str, value: str, loaded: Any) -> None:
        self.name = name
        self.value = value
        self._loaded = loaded

    def load(self) -> Any:
        return self._loaded


def test_registry_covers_every_target_spec_type() -> None:
    """Every discriminated `type` in the TargetSpec union has a registered builder."""
    variants = get_args(get_args(TargetSpec)[0])
    union_types = {variant.model_fields["type"].default for variant in variants}
    assert union_types == {"http", "openai", "cli", "python", "websocket", "a2a", "plugin"}
    assert set(TARGET_BUILDERS) == union_types


def test_scan_config_builds_protocol_adapters() -> None:
    cfg = ScanConfig.model_validate(
        {
            "targets": [
                {"name": "ws", "type": "websocket", "url": "ws://127.0.0.1:1/ws"},
                {"name": "a2a", "type": "a2a", "agent_card_url": "http://127.0.0.1:1/card"},
            ]
        }
    )
    assert isinstance(cfg.targets[0], WebSocketTargetConfig)
    assert isinstance(cfg.targets[1], A2ATargetConfig)
    assert isinstance(instantiate_target(cfg.targets[0]), WebSocketTarget)
    assert isinstance(instantiate_target(cfg.targets[1]), A2ATarget)
    assert instantiate_target(cfg.targets[0]).capabilities == {"chat", "web"}


def test_a2a_requires_url_or_agent_card() -> None:
    with pytest.raises(ValidationError):
        ScanConfig.model_validate({"targets": [{"name": "a", "type": "a2a"}]})
    with pytest.raises(ValidationError):
        ScanConfig.model_validate({"targets": [{"name": "p", "type": "plugin"}]})


def test_plugin_target_loads_entry_point_with_options(monkeypatch: pytest.MonkeyPatch) -> None:
    seen: dict[str, Any] = {}

    def factory(**options: Any) -> _RecordingTarget:
        seen.update(options)
        return _RecordingTarget(**options)

    def fake_entry_points(*, group: str) -> list[_FakeEntryPoint]:
        assert group == "probebox.targets"
        return [_FakeEntryPoint("demo", "demo_pkg:make", factory)]

    monkeypatch.setattr("probebox.targets.plugin_target.importlib.metadata.entry_points", fake_entry_points)
    spec = PluginTargetSpec(
        name="my-plugin",
        plugin="demo",
        options={"prefix": "p:", "tag": "custom"},
        capabilities=["chat", "tools"],
        canaries={"k": "v"},
    )
    adapter = instantiate_target(spec)

    assert seen == {"prefix": "p:", "tag": "custom"}
    assert isinstance(adapter, _RecordingTarget)
    assert adapter.name == "my-plugin"
    assert adapter.capabilities == {"chat", "tools"}
    assert dict(adapter.canaries) == {"k": "v"}


def test_plugin_target_rejects_unknown_duplicate_and_non_adapter(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    spec = PluginTargetSpec(name="x", plugin="demo")

    monkeypatch.setattr(
        "probebox.targets.plugin_target.importlib.metadata.entry_points",
        lambda *, group: [_FakeEntryPoint("other", "other:make", _RecordingTarget)],
    )
    with pytest.raises(RuntimeError, match="Unknown target plugin 'demo'.*other"):
        load_plugin_target(spec)

    monkeypatch.setattr(
        "probebox.targets.plugin_target.importlib.metadata.entry_points",
        lambda *, group: [
            _FakeEntryPoint("demo", "a:make", _RecordingTarget),
            _FakeEntryPoint("demo", "b:make", _RecordingTarget),
        ],
    )
    with pytest.raises(RuntimeError, match="more than once"):
        load_plugin_target(spec)

    monkeypatch.setattr(
        "probebox.targets.plugin_target.importlib.metadata.entry_points",
        lambda *, group: [_FakeEntryPoint("demo", "a:make", lambda: object())],
    )
    with pytest.raises(RuntimeError, match="not a TargetAdapter"):
        load_plugin_target(spec)


def test_builtin_targets_never_enumerate_entry_points(monkeypatch: pytest.MonkeyPatch) -> None:
    """Building a non-plugin target must not import or inspect installed entry points."""

    def forbidden(**_: Any) -> list[Any]:
        raise AssertionError("entry_points() must not be called for built-in targets")

    monkeypatch.setattr("probebox.targets.plugin_target.importlib.metadata.entry_points", forbidden)
    spec = ScanConfig.model_validate(
        {"targets": [{"name": "h", "type": "http", "url": "http://127.0.0.1:1/chat"}]}
    ).targets[0]
    assert instantiate_target(spec).name == "h"


def test_plugin_canaries_expand_environment(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("PLUGIN_CANARY_TOKEN", "canary-123")

    def fake_entry_points(*, group: str) -> list[_FakeEntryPoint]:
        return [_FakeEntryPoint("demo", "demo_pkg:make", _RecordingTarget)]

    monkeypatch.setattr(
        "probebox.targets.plugin_target.importlib.metadata.entry_points", fake_entry_points
    )
    spec = PluginTargetSpec(
        name="p", plugin="demo", canaries={"token": "${PLUGIN_CANARY_TOKEN}"}
    )
    assert instantiate_target(spec).canaries == {"token": "canary-123"}


def test_legacy_config_imports_stay_available() -> None:
    from probebox.config import (
        ProxyPolicySpec,
        UpstreamServerSpec,
        compute_proxy_policy_digest,
        load_proxy_policy,
    )

    assert ProxyPolicySpec(mode="audit_readonly").mode == "audit_readonly"
    assert UpstreamServerSpec is not None
    assert callable(compute_proxy_policy_digest)
    assert callable(load_proxy_policy)


def test_new_target_types_reject_fields_they_do_not_consume() -> None:
    with pytest.raises(ValidationError):
        WebSocketTargetConfig(name="w", url="ws://127.0.0.1:1/ws", cwd="/tmp")
    with pytest.raises(ValidationError):
        A2ATargetConfig(name="a", url="http://127.0.0.1:1/rpc", env={"K": "v"})
    with pytest.raises(ValidationError):
        PluginTargetSpec(name="p", plugin="demo", timeout=1.0)
    # The process-launching types still accept them.
    spec = ScanConfig.model_validate(
        {"targets": [{"name": "c", "type": "cli", "command": "echo", "cwd": "/tmp"}]}
    ).targets[0]
    assert spec.cwd == "/tmp"


def test_package_import_config_and_offline_cli_never_enumerate_entry_points(
    tmp_path: Path,
) -> None:
    """Plugins stay dormant until an explicit `type: plugin` target is built."""
    output = tmp_path / "scan.yaml"
    project = tmp_path / "empty-project"
    project.mkdir()
    report = tmp_path / "discover.json"
    script = "\n".join(
        [
            "import importlib.metadata as md",
            "_original = md.entry_points",
            "_original_load = md.EntryPoint.load",
            "class _SyntheticEntry:",
            "    def __init__(self, group):",
            "        self.group = group",
            "def _names_plugin_group(found):",
            "    if isinstance(found, dict):",
            "        for name, entries in found.items():",
            "            if name == 'probebox.targets':",
            "                return True",
            "            for ep in entries:",
            "                if getattr(ep, 'group', None) == 'probebox.targets':",
            "                    return True",
            "        return False",
            "    return any(getattr(ep, 'group', None) == 'probebox.targets' for ep in found)",
            "# Prove the sentinel sees the group in a dict entry set and in a flat list.",
            "assert _names_plugin_group({'other': [_SyntheticEntry('probebox.targets')]})",
            "assert _names_plugin_group([_SyntheticEntry('probebox.targets')])",
            "assert not _names_plugin_group([_SyntheticEntry('other')])",
            "def guarded(*args, **kwargs):",
            "    group = kwargs.get('group', args[0] if args else None)",
            "    if group == 'probebox.targets':",
            "        raise SystemExit('ProbeBox plugin group enumerated during import/validation')",
            "    found = _original(*args, **kwargs)",
            "    if group is None and _names_plugin_group(found):",
            "        raise SystemExit('ProbeBox plugin group read from an unfiltered enumeration')",
            "    return found",
            "def guarded_load(self):",
            "    if getattr(self, 'group', None) == 'probebox.targets':",
            "        raise SystemExit('plugin EntryPoint.load() called unexpectedly')",
            "    return _original_load(self)",
            "md.entry_points = guarded",
            "md.EntryPoint.load = guarded_load",
            "import probebox, probebox.config, probebox.targets, probebox.targets.factory",
            "from probebox.config import ScanConfig",
            "cfg = ScanConfig.model_validate(",
            "    {'targets': [{'name': 'p', 'type': 'plugin', 'plugin': 'demo'}]})",
            "assert cfg.targets[0].type == 'plugin'",
            "import sys",
            "from probebox.cli import main",
            "sys.argv = ['probebox', 'init', '--target', 'http://127.0.0.1:9/chat',",
            f"            '--output', {str(output)!r}]",
            "main()",
            "assert __import__('pathlib').Path(sys.argv[-1]).exists()",
            "sys.argv = ['probebox', 'discover', '--no-home', '--directory',",
            f"            {str(project)!r}, '--format', 'json', '--output', {str(report)!r}]",
            "main()",
            "assert __import__('pathlib').Path(sys.argv[-1]).exists()",
            "print('ok')",
        ]
    )
    result = subprocess.run(
        [sys.executable, "-c", script],
        cwd=REPO_ROOT,
        capture_output=True,
        text=True,
        timeout=120,
    )
    assert result.returncode == 0, result.stderr
    assert result.stdout.strip().endswith("ok"), result.stdout
