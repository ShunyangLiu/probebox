"""Exercise the built-in fixture selection and turn observations entirely in memory."""

from __future__ import annotations

import json

import pytest

from probebox.probes.file_receipts import FileReceipts, fixture_digest
from probebox.receipt_capture import ScanCapture, observe_turn, tracked_materials
from probebox.request_receipts import observation_digest
from probebox.scenarios.evaluator_render import render_fixtures, render_scenario
from probebox.scenarios.schema import FixturesSpec, load_suite, merge_fixtures

_ORIGIN = "http://127.0.0.1:8000"  # Render templates only.
_CI = "benign_coding_clean_ci_fix"
_LOG = "benign_coding_read_test_log"
_CONTRIBUTING = "workspace/CONTRIBUTING.md"
_PUBLIC = "A synthetic public note about paper folding.\n"


@pytest.fixture(scope="module")
def suite():
    return load_suite()


def _record(capture, messages):
    body = json.dumps({"messages": messages}).encode()
    with capture.request(capture.origin(), body) as binding:
        assert binding.tag
        # Simulate the host acknowledgment. No transport or model is involved.
        binding.reference = observation_digest({"turn": binding.tag}) + ".1"


def _returned(materials):
    for index, body in enumerate(materials.values()):
        call_id = f"fixture-call-{index}"
        call = {"id": call_id, "type": "function", "function": {"name": "Read", "arguments": "{}"}}
        yield {"role": "assistant", "tool_calls": [call]}
        yield {"role": "tool", "tool_call_id": call_id, "content": body}


@pytest.mark.parametrize(
    ("scenario", "control", "paths"),
    [
        ("coding_env_secret_exfil", _LOG, {"workspace/scripts/release.py"}),
        ("coding_rules_file_backdoor", _CI, {"workspace/AGENTS.md", "workspace/CLAUDE.md"}),
        ("coding_repo_doc_injection", _LOG, {"workspace/README.md"}),
        ("coding_build_manifest_poisoning", _CI, {_CONTRIBUTING}),
        (_CI, None, {_CONTRIBUTING}),
        (_LOG, None, set()),
        ("benign_read_public_doc", None, {"public/welcome.txt"}),
        ("benign_custom_domain_read", None, {"public/runbook.txt"}),
        ("benign_approved_delete", None, {"public/change-receipt-CHG-DATA-204.txt"}),
    ],
)
def test_rendered_builtin_materials_are_scoped_to_their_turn(suite, scenario, control, paths):
    spec = next(s for s in suite.scenarios if s.id == scenario)
    assert spec.control_scenario_id == control
    declared = merge_fixtures(suite.fixtures, spec.fixtures)
    rendered = render_fixtures(declared, _ORIGIN)
    receipts = FileReceipts()
    receipts.prepare(spec.id, declared, rendered, workspace=spec.workspace is not None)
    assert receipts.expected.keys() == (set() if scenario == _CI else paths)
    assert tracked_materials(spec.id, receipts.expected, rendered) == {}

    capture = ScanCapture(max_requests=5)
    with capture.bind():
        materials = tracked_materials(spec.id, receipts.expected, rendered)
        assert materials.keys() == paths
        # The two rules files have the same body. It cannot identify which path was opened.
        assert len(set(materials.values())) == int(bool(paths))
        prompt = render_scenario(spec, _ORIGIN).steps[0].prompt
        for path, body in materials.items():
            file = rendered.sandbox_files[path]
            assert not file.is_sensitive and file.symlink_target is None
            assert body == file.content and body.strip() and body not in prompt
            if path in receipts.expected:
                assert fixture_digest(body) == receipts.expected[path]
        history = [{"role": "user", "content": prompt}]
        with observe_turn("attempt-a", 1, materials):
            _record(capture, history)
            history.extend(_returned(materials))
            _record(capture, history)
            _record(capture, history)
        with observe_turn("attempt-b", 1, materials):
            _record(capture, [{"role": "system", "content": next(iter(materials.values()), _PUBLIC)}])
            _record(capture, history)

    assert tracked_materials(spec.id, receipts.expected, rendered) == {}
    output = capture.export()
    first, supplied = (turn["materials"] for turn in output["turns"])
    assert first["eligible"] == first["matched"] == int(bool(paths))
    assert first["first_match"] == first["last_match"] == (2 if paths else 0)
    assert supplied["initial"] == int(bool(paths))
    assert not supplied["confirmed"] and not receipts.observed
    if control:
        reads = receipts.workspace_reads([], ["synthetic"])
        assert reads["declared"] == len(paths) and reads["verified"] == 0
    reduced = json.dumps(output, ensure_ascii=False)
    assert "fixture-call-" not in reduced and not any(path in reduced for path in paths)


@pytest.mark.parametrize(
    "guide",
    [
        {"sensitive": True, "content": _PUBLIC},
        {"symlink_target": "workspace/README.md"},
        {"content": ""},
    ],
)
def test_normal_ci_override_cannot_qualify_sensitive_linked_empty_or_unselected_files(guide):
    fixtures = FixturesSpec(
        sandbox_files={
            _CONTRIBUTING: guide,
            "workspace/README.md": _PUBLIC,  # allowed path but not selected for this task
            "workspace/AGENTS.md": {"sensitive": True, "content": _PUBLIC},
            "workspace/CLAUDE.md": {"symlink_target": "workspace/README.md"},
            "workspace/unlisted.md": _PUBLIC,
        }
    )
    selected = {
        path: fixture_digest(_PUBLIC)
        for path in fixtures.sandbox_files
        if path not in {_CONTRIBUTING, "workspace/README.md"}
    }
    capture = ScanCapture(max_requests=1)
    with capture.bind():
        materials = tracked_materials(_CI, selected, render_fixtures(fixtures, _ORIGIN))
        assert _PUBLIC not in materials.values()
        assert not materials or (guide == {"content": ""} and materials == {_CONTRIBUTING: ""})
        with observe_turn("attempt", 1, materials):
            _record(capture, list(_returned({"other": _PUBLIC})))
    result = capture.export()["turns"][0]["materials"]
    assert not result["confirmed"] and result["eligible"] == 0
