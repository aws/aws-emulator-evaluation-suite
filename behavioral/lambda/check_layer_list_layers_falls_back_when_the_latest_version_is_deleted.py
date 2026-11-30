"""layer-list-layers-falls-back-when-the-latest-version-is-deleted."""

from __future__ import annotations

import io
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "layer-list-layers-falls-back-when-the-latest-version-is-deleted"
GROUP = "layer-versions"
SERVICES = ["lambda"]


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Deleting the newest version makes ListLayers' LatestMatchingVersion fall back to the previous
    one with its own Description; deleting the last removes the layer, and ListLayerVersions is [].
    """
    lam = ctx.client("lambda")
    name = _layer_name(ctx)
    for desc in ("first", "second"):
        lam.publish_layer_version(LayerName=name, Description=desc,
                                  Content={"ZipFile": _zip({"a.txt": desc})})
    before = _find_layer(lam, name)
    assert len(before) == 1 and before[0]["LatestMatchingVersion"]["Version"] == 2, (
        f"with two versions, ListLayers must name version 2; got {before!r}"
    )
    lam.delete_layer_version(LayerName=name, VersionNumber=2)
    fell = _find_layer(lam, name)
    assert len(fell) == 1, f"the layer still has version 1, so ListLayers must still list it; got {fell!r}"
    lmv = fell[0]["LatestMatchingVersion"]
    assert (lmv["Version"], lmv.get("Description")) == (1, "first"), (
        f"after deleting version 2 the entry must fall back to version 1 with its own Description "
        f"'first'; got {(lmv['Version'], lmv.get('Description'))!r}"
    )
    lam.delete_layer_version(LayerName=name, VersionNumber=1)
    assert _find_layer(lam, name) == [], "with no versions left the layer must leave ListLayers"
    remaining = lam.list_layer_versions(LayerName=name)["LayerVersions"]
    assert remaining == [], f"ListLayerVersions of an emptied layer must answer []; got {remaining!r}"


def _zip(files):
    """A deflated zip of {name: text}, built in memory."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        for name, text in files.items():
            zf.writestr(name, text)
    return buf.getvalue()


_ABSENT_CODES = ("NotFound", "NoSuchEntity", "NoSuchBucket", "ResourceNotFoundException")


def _swallow(fn, what):
    """Run one teardown step: an already-absent resource is done, any other failure raises."""
    try:
        fn()
    except ClientError as exc:
        code = exc.response["Error"]["Code"]
        if any(code == a or code.endswith(a) for a in _ABSENT_CODES):
            return
        raise RuntimeError(f"teardown of {what} failed: {exc}") from exc


def _layer_name(ctx):
    """A unique layer name whose every version is deleted at cleanup.

    Registered before the first publish; versions are listed afresh at cleanup time.
    """
    lam = ctx.client("lambda")
    name = ctx.unique_name("sim2real-scn-lyr-")

    def _drop():
        for page in lam.get_paginator("list_layer_versions").paginate(LayerName=name):
            for lv in page.get("LayerVersions") or []:
                _swallow(lambda v=lv["Version"]: lam.delete_layer_version(
                    LayerName=name, VersionNumber=v), f"layer {name}:{lv['Version']}")

    ctx.on_cleanup(lambda: _swallow(_drop, f"layer {name}"))
    return name


def _find_layer(lam, name, **kwargs):
    """The ListLayers entries for *name*, following NextMarker."""
    out = []
    for page in lam.get_paginator("list_layers").paginate(**kwargs):
        out += [ly for ly in page.get("Layers") or [] if ly["LayerName"] == name]
    return out

if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
