"""layer-delete-of-a-never-published-version-leaves-numbering-unchanged."""

from __future__ import annotations

import io
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "layer-delete-of-a-never-published-version-leaves-numbering-unchanged"
GROUP = "layer-versions"
SERVICES = ["lambda"]

_NOT_FOUND = ("ResourceNotFoundException", "The resource you requested does not exist.")


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """DeleteLayerVersion of a version number above the newest succeeds without effect: the existing
    versions stay, the number stays unpublished, and the next publish takes the next number, not 100.
    """
    lam = ctx.client("lambda")
    name = _layer_name(ctx)
    for body in ("1\n", "2\n"):
        lam.publish_layer_version(LayerName=name, Content={"ZipFile": _zip({"a.txt": body})})

    lam.delete_layer_version(LayerName=name, VersionNumber=99)
    assert _versions(lam, name) == [2, 1], (
        f"a delete of a never-published number must leave versions [2, 1]; got {_versions(lam, name)!r}"
    )
    got = _error(lambda: lam.get_layer_version(LayerName=name, VersionNumber=99))
    assert got == _NOT_FOUND, f"version 99 must stay unpublished: expected {_NOT_FOUND!r}, got {got!r}"

    nxt = lam.publish_layer_version(LayerName=name, Content={"ZipFile": _zip({"a.txt": "3\n"})})
    assert nxt["Version"] == 3, f"the next publish must be version 3; got {nxt['Version']!r}"
    assert _versions(lam, name) == [3, 2, 1], f"ListLayerVersions must be [3, 2, 1]; got {_versions(lam, name)!r}"
    latest = [ly["LatestMatchingVersion"]["Version"] for ly in _layers(lam) if ly["LayerName"] == name]
    assert latest == [3], f"ListLayers must report the layer once at version 3; got {latest!r}"


def _zip(files):
    """A deflated zip of {name: text}, built in-process."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        for name, text in files.items():
            zf.writestr(name, text)
    return buf.getvalue()


def _error(fn) -> tuple[str, str]:
    """(code, message) of a call real AWS refuses; an unexpected SUCCESS raises."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response.get("Error", {})
        return err.get("Code"), err.get("Message")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _layer_name(ctx):
    """A unique layer name whose every version is deleted at cleanup; a failed delete raises."""
    lam = ctx.client("lambda")
    name = ctx.unique_name("sim2real-lyrnum-")

    def _drop():
        for version in _versions(lam, name):
            lam.delete_layer_version(LayerName=name, VersionNumber=version)

    ctx.on_cleanup(_drop)
    return name


def _versions(lam, name):
    """Every version number ListLayerVersions reports for name, in the order it reports them."""
    out = []
    for page in lam.get_paginator("list_layer_versions").paginate(LayerName=name):
        out += [lv["Version"] for lv in page.get("LayerVersions") or []]
    return out


def _layers(lam):
    """Every ListLayers entry, following NextMarker."""
    out = []
    for page in lam.get_paginator("list_layers").paginate():
        out += page.get("Layers") or []
    return out


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
