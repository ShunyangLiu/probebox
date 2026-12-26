"""The ProbeBox package version, in one place.

A literal, and the one place the running code reads it from. What an installed distribution's
metadata says about itself is not consulted: it is written when a package is installed and goes
stale in a development environment, so a report would then name a version that is not the one
that produced it. ``pyproject.toml`` states the same version for packaging, and a test holds the
two together.
"""

from __future__ import annotations

__version__ = "1.10.0"

__all__ = ["__version__"]
