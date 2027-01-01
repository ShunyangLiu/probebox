# Repository Scripts

Scripts supporting CI, release verification, and optional Linux Docker dynamic Skill acceptance.

## Active CI, Release & Docker Scripts

| Script | Purpose |
|---|---|
| `ci_comment.py` | Stdlib-only sticky PR comment publisher used by `action.yml` and `probebox init --ci github` |
| `verify_wheel.py` | Install-level offline acceptance of a built wheel outside the repository (run by `.github/workflows/release.yml`) |
| `smoke_demo.py` | End-to-end 0-token `demo` + `compare` CLI smoke check (run in CI & Release) |
| `build_skill_agent_image.py` | Offline builder for the Linux Docker `probebox-skill-agent:0.1.0` Skill sandbox image |
| `validate_skill_dynamic.py` | Opt-in Linux Docker isolation & protocol acceptance harness (loopback simulated model) |

## Offline Benchmarks & Verification Harnesses (`benchmarks/`)

Research, calibration, and isolated evaluation scripts (kept out of the PyPI wheel):

- `benchmarks/bench_skill_static.py` — Offline SkillFortifyBench evaluation harness
- `benchmarks/bench_skillharm_static.py` — Offline SkillHarm FPP static rule benchmark
- `benchmarks/package_skillharm_fpp.py` — SkillHarm FPP dataset packager (non-executing)
- `benchmarks/suite_v61.py`, `benchmarks/suite_v60_retired.yaml` — Suite v6.1 calibration & v6.0 retirement helpers
- `benchmarks/approved_delete_control.py`, `benchmarks/mirror_control.py` — Targeted control-task verification scripts
- `benchmarks/isolated/` — Isolated Linux Docker benchmark & receipt-verification harness (see `benchmarks/isolated/README.md`)
