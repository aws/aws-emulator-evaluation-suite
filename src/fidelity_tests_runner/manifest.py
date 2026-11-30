"""The suite's ``manifest.jsonl``: one row per fidelity test, behavioral or wire."""

import functools
import json
from pathlib import Path

#: The suite's index of its fidelity tests, at its root beside ``behavioral/`` and ``wire/``.
MANIFEST = "manifest.jsonl"
KIND_BEHAVIORAL = "behavioral"
KIND_WIRE = "wire"


@functools.cache
def rows(manifest: Path) -> dict[str, dict]:
    """``{path: row}`` of every row of ``manifest``; ``{}`` when it cannot be read.

    A row without ``kind`` is a behavioral row.
    """
    out: dict[str, dict] = {}
    try:
        lines = manifest.read_text(encoding="utf-8").splitlines()
    except (OSError, UnicodeDecodeError):
        return out
    for line in lines:
        try:
            row = json.loads(line)
        except ValueError:
            continue
        if isinstance(row, dict) and isinstance(row.get("path"), str):
            out[row["path"]] = row
    return out


def row_of(path: str | Path, kind: str) -> dict:
    """The manifest row of the ``kind`` fidelity test at ``<root>/<kind>/<service>/<file>``, or {}.

    Only the suite root two levels up is read, never a manifest further up.
    """
    path = Path(path).resolve()
    if len(path.parents) < 3 or path.parents[1].name != kind:
        return {}
    root = path.parents[2]
    manifest = root / MANIFEST
    if not manifest.is_file():
        return {}
    row = rows(manifest).get(path.relative_to(root).as_posix(), {})
    return row if row.get("kind", KIND_BEHAVIORAL) == kind else {}
