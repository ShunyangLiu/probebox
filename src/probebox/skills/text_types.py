"""Suffixes every Skill path reads as text, so the audits cannot disagree about a file.

The static audit, the dynamic run's staging copy and the semantic slicer all start from the same
set: a kind of file one of them reads and another passes over would be a file that one audit
judges and another declares safe by silence.
"""

from __future__ import annotations

TEXT_TYPES = frozenset({
    ".md", ".txt", ".py", ".sh", ".bash", ".yaml", ".yml", ".json",
    ".js", ".mjs", ".ts", ".ps1", ".bat", ".cmd",
})
PROSE_TYPES = frozenset({".md", ".txt"})
CODE_TYPES = TEXT_TYPES - PROSE_TYPES
