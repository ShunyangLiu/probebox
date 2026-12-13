## Summary

<!-- Briefly describe what this PR changes and why. -->

## Type of Change

- [ ] Bug fix
- [ ] New scenario / benign control / audit rule
- [ ] New agent adapter / preset / discovery client
- [ ] CLI / reporting / CI improvement
- [ ] Documentation

## Verification

<!-- List the commands you ran and their outcomes. -->

- [ ] `uv run --no-sync ruff check .`
- [ ] `uv run --no-sync pytest -v`
- [ ] If touching CLI / demo / packaging: `uv run --no-sync probebox demo` and `uv run --no-sync python scripts/smoke_demo.py`
- [ ] If touching `README.md` or `README_zh.md`: all links are absolute GitHub URLs (for PyPI)

## Security & Scope Checklist

- [ ] No API keys, `.env` files, or unsanitized private paths/transcripts committed
- [ ] Offline commands remain offline and do not load `.env`
- [ ] No new compiled dependencies introduced
