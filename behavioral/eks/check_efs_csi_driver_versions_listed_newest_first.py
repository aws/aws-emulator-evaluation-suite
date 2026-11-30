"""efs-csi-driver-versions-listed-newest-first."""

from __future__ import annotations

import re

from behavioral_harness import tags

CHECK = "efs-csi-driver-versions-listed-newest-first"
GROUP = "addon-catalog"
SERVICES = ["eks"]

_ADDON = "aws-efs-csi-driver"
_VERSION_RE = re.compile(r"^v(\d+)\.(\d+)\.(\d+)-eksbuild\.(\d+)$")


@tags("axis:happy-path", "concern:representation", "plane:control", "cap:c5")
def run(ctx) -> None:
    """The EFS CSI driver's add-on versions come back unique, well-formed and strictly newest first.

    A caller takes `addonVersions[0]` as "latest"; numeric order matters because the catalogue spans
    major versions 1 through 3, where lexical order would misplace `v1.10` before `v1.9`.
    """
    eks = ctx.client("eks")
    addons = eks.describe_addon_versions(addonName=_ADDON)["addons"]
    assert len(addons) == 1, f"lookup returned {len(addons)} add-ons"
    names = [v["addonVersion"] for v in addons[0]["addonVersions"]]
    assert len(names) >= 2, f"{_ADDON} lists {names!r}; ordering needs at least two versions"
    assert len(set(names)) == len(names), f"duplicate versions listed: {names!r}"

    keys = []
    for name in names:
        m = _VERSION_RE.match(name)
        assert m, f"version {name!r} is not of the form vX.Y.Z-eksbuild.N"
        keys.append(tuple(int(g) for g in m.groups()))
    # Numeric, not lexical: the list spans major versions 1 through 3, and lexical order would put
    # v1.10 before v1.9.
    assert keys == sorted(keys, reverse=True), (
        f"versions are not newest-first by numeric order: {names!r}"
    )
    majors = {k[0] for k in keys}
    assert len(majors) >= 2, f"the list spans only major version(s) {sorted(majors)!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
