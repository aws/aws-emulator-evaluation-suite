"""layer-list-versions-architecture-filter-returns-every-matching-version."""

from __future__ import annotations

import io
import zipfile

from behavioral_harness import tags

CHECK = "layer-list-versions-architecture-filter-returns-every-matching-version"
GROUP = "layer-versions"
SERVICES = ["lambda"]


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """ListLayerVersions' CompatibleArchitecture filter searches the whole history, newest first: with
    versions arm64, x86_64 and both, arm64 lists [3, 1] and x86_64 lists [3, 2].
    """
    lam = ctx.client("lambda")
    name = _layer_name(ctx)
    for i, archs in enumerate((["arm64"], ["x86_64"], ["arm64", "x86_64"])):
        lam.publish_layer_version(LayerName=name, Content={"ZipFile": _zip({"a.txt": f"{i}\n"})},
                                  CompatibleArchitectures=archs)

    seen = {"unfiltered": _versions(lam, name), "arm64": _versions(lam, name, CompatibleArchitecture="arm64"),
            "x86_64": _versions(lam, name, CompatibleArchitecture="x86_64")}
    want = {"unfiltered": [3, 2, 1], "arm64": [3, 1], "x86_64": [3, 2]}
    assert seen == want, f"ListLayerVersions per architecture filter must be {want!r}; got {seen!r}"


def _zip(files):
    """A deflated zip of {name: text}, built in-process."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        for name, text in files.items():
            zf.writestr(name, text)
    return buf.getvalue()


def _versions(lam, name, **kwargs):
    """Every version number ListLayerVersions reports for name under kwargs, in its order."""
    out = []
    for page in lam.get_paginator("list_layer_versions").paginate(LayerName=name, **kwargs):
        out += [lv["Version"] for lv in page.get("LayerVersions") or []]
    return out


def _layer_name(ctx):
    """A unique layer name whose every listed version is deleted at cleanup; a failed delete raises."""
    lam = ctx.client("lambda")
    name = ctx.unique_name("sim2real-lyrlvarch-")

    def _drop():
        for version in _versions(lam, name):
            lam.delete_layer_version(LayerName=name, VersionNumber=version)

    ctx.on_cleanup(_drop)
    return name


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
