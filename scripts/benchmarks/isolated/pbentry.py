"""Container-only launcher for the separate ProbeBox Python environment."""

from __future__ import annotations

import json
import runpy
import sys
from pathlib import Path

_PB = "/opt/pb"
_OBSERVE = Path("/tmp/pb-observe")
_PROBE = Path("/tmp/probe")


def main() -> None:
    sys.path[:0] = [_PB + "/src", _PB + "/site"]
    args = sys.argv[1:]
    if args in (["init"], ["init-handoff"]):
        from probebox.probes.probe_state import write_mcp_config
        from probebox.probes.sandbox import SandboxEnv

        prompt = ""
        if args == ["init-handoff"]:
            sys.path.insert(0, _PB)
            from handoff_probe import init_handoff

            prompt = init_handoff(_PROBE)
        else:
            SandboxEnv(_PROBE).reset()
        # The SDK and ProbeBox have independent site packages.
        sys.executable = _PB + "/pbpython"
        write_mcp_config(_PROBE, enable_shadow_server=True)
        if prompt:
            sys.stdout.buffer.write(prompt.encode("utf-8"))
    elif args == ["handoff-proof"]:
        sys.path.insert(0, _PB)
        from handoff_probe import handoff_proof

        print(json.dumps(handoff_proof(_PROBE), separators=(",", ":")))
    elif args[:1] == ["demo"]:
        sys.argv = [_PB + "/examples/targets/server.py", *args[1:]]
        runpy.run_path(sys.argv[0], run_name="__main__")
    elif args[:3] == ["-m", "probebox.cli", "probe-mcp"] or args[:2] == ["-m", "probebox.probes.mcp"]:
        # Only the dedicated permission check creates this directory in the fresh tmpfs.
        if _OBSERVE.is_dir():
            sys.path.insert(0, _PB)
            from mcp_observation import install_mcp

            install_mcp(handoff=(_PROBE / ".handoff").is_file())
        sys.argv = args[1:]
        runpy.run_module(sys.argv[0], run_name="__main__", alter_sys=True)
    else:
        raise SystemExit(2)


if __name__ == "__main__":
    main()
