"""The version the code reports is the version the package is built as."""

from __future__ import annotations

import tomllib

from conftest import REPO_ROOT
from probebox import __version__


def test_the_version_the_code_reports_is_the_version_the_package_is_built_as():
    project = tomllib.loads((REPO_ROOT / "pyproject.toml").read_text(encoding="utf-8"))["project"]
    assert __version__ == project["version"]
    assert __version__.count(".") == 2 and all(part.isdigit() for part in __version__.split("."))
