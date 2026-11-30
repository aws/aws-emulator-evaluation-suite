"""layer-version-numbers-are-not-reused-after-deletion."""

from __future__ import annotations

import io
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "layer-version-numbers-are-not-reused-after-deletion"
GROUP = "layer-versions"
SERVICES = ["lambda"]


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Layer version numbers only go up: after deleting version 3 the next publish is 4, and after
    deleting every version (the layer leaves ListLayers) the next publish is 5, not 1.
    """
    lam = ctx.client("lambda")
    name = _layer_name(ctx)

    def publish():
        return lam.publish_layer_version(LayerName=name, Content={"ZipFile": _zip({"a.txt": "x\n"})})["Version"]

    first = [publish(), publish(), publish()]
    assert first == [1, 2, 3], f"three publishes of a new name must be [1, 2, 3]; got {first!r}"
    lam.delete_layer_version(LayerName=name, VersionNumber=3)
    after_one = publish()
    assert after_one == 4, f"after deleting version 3 the next publish must be 4, never a reuse; got {after_one!r}"
    for v in _versions(lam, name):
        lam.delete_layer_version(LayerName=name, VersionNumber=v)
    assert _find_layer(lam, name) == [], "with every version deleted the layer must leave ListLayers"
    after_all = publish()
    assert after_all == 5, (
        f"after deleting every version, the next publish under the same name must be 5; got {after_all!r}"
    )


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


def _versions(lam, name, **kwargs):
    """Every version number ListLayerVersions reports for *name*, in the order it reports them."""
    out = []
    for page in lam.get_paginator("list_layer_versions").paginate(LayerName=name, **kwargs):
        out += [lv["Version"] for lv in page.get("LayerVersions") or []]
    return out


def _find_layer(lam, name, **kwargs):
    """The ListLayers entries for *name*, following NextMarker."""
    out = []
    for page in lam.get_paginator("list_layers").paginate(**kwargs):
        out += [ly for ly in page.get("Layers") or [] if ly["LayerName"] == name]
    return out

if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
