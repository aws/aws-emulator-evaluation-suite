"""layer-list-layers-combined-runtime-and-architecture-filters-judge-one-newest-version."""

from __future__ import annotations

import io
import zipfile

from behavioral_harness import tags

CHECK = "layer-list-layers-combined-runtime-and-architecture-filters-judge-one-newest-version"
GROUP = "layer-versions"
SERVICES = ["lambda"]


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """ListLayers' CompatibleRuntime and CompatibleArchitecture filters, given together, are a
    conjunction judged against one newest version, never the union of whichever version satisfies
    each filter alone. ListLayerVersions, which scans the whole history, has no such restriction.
    """
    lam = ctx.client("lambda")
    name = _layer_name(ctx)
    lam.publish_layer_version(LayerName=name, Content={"ZipFile": _zip({"a.txt": "v1\n"})},
                              CompatibleRuntimes=["python3.12"], CompatibleArchitectures=["arm64"])
    lam.publish_layer_version(LayerName=name, Content={"ZipFile": _zip({"a.txt": "v2\n"})},
                              CompatibleRuntimes=["python3.12"], CompatibleArchitectures=["x86_64"])

    # Positive controls: each filter alone is satisfied by the newest version (2).
    seen_single = {"runtime": _latest(lam, name, CompatibleRuntime="python3.12"),
                   "arch": _latest(lam, name, CompatibleArchitecture="x86_64")}
    assert seen_single == {"runtime": 2, "arch": 2}, (
        f"each filter alone must name version 2, the newest; got {seen_single!r}"
    )

    # The subject: combined, python3.12 matches version 2 and arm64 matches only version 1 (older).
    # No single version satisfies both at once, so the layer must be absent -- not present via the
    # union of each filter's own best match.
    mismatched = _latest(lam, name, CompatibleRuntime="python3.12", CompatibleArchitecture="arm64")
    assert mismatched is None, (
        f"ListLayers(CompatibleRuntime=python3.12, CompatibleArchitecture=arm64) must find no "
        f"layer, since no single version is both python3.12 and arm64; got "
        f"LatestMatchingVersion={mismatched!r}"
    )

    # Restore-style control: when both filters DO hold on the newest version, the combination matches.
    matched = _latest(lam, name, CompatibleRuntime="python3.12", CompatibleArchitecture="x86_64")
    assert matched == 2, (
        f"ListLayers(CompatibleRuntime=python3.12, CompatibleArchitecture=x86_64) must name version "
        f"2, which satisfies both filters at once; got {matched!r}"
    )

    # ListLayerVersions has no newest-only restriction: the same combined filter still finds
    # version 1 by scanning the whole history.
    still_listed = [lv["Version"] for lv in lam.list_layer_versions(
        LayerName=name, CompatibleRuntime="python3.12", CompatibleArchitecture="arm64")["LayerVersions"]]
    assert still_listed == [1], (
        f"ListLayerVersions(CompatibleRuntime=python3.12, CompatibleArchitecture=arm64) must still "
        f"report [1]; got {still_listed!r}"
    )


# =====
def _zip(files):
    """A deflated zip of {name: text}, built in-process."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        for name, text in files.items():
            zf.writestr(name, text)
    return buf.getvalue()


def _latest(lam, name, **kwargs):
    """LatestMatchingVersion.Version ListLayers reports for name under kwargs, or None if unlisted."""
    found = []
    for page in lam.get_paginator("list_layers").paginate(**kwargs):
        found += [ly for ly in page.get("Layers") or [] if ly["LayerName"] == name]
    assert len(found) <= 1, f"ListLayers must report a layer at most once; got {len(found)} entries"
    return found[0]["LatestMatchingVersion"]["Version"] if found else None


def _layer_name(ctx):
    """A unique layer name whose every listed version is deleted at cleanup; a failed delete raises."""
    lam = ctx.client("lambda")
    name = ctx.unique_name("sim2real-lyrarch-")

    def _drop():
        for page in lam.get_paginator("list_layer_versions").paginate(LayerName=name):
            for lv in page.get("LayerVersions") or []:
                lam.delete_layer_version(LayerName=name, VersionNumber=lv["Version"])

    ctx.on_cleanup(_drop)
    return name


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
