"""layer-list-versions-pagination-walks-newest-to-oldest."""

from __future__ import annotations

import io
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "layer-list-versions-pagination-walks-newest-to-oldest"
GROUP = "layer-versions"
SERVICES = ["lambda"]


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """With MaxItems=1, ListLayerVersions pages one version at a time with a NextMarker on every
    page but the last; following the marker visits each of the three versions exactly once.
    """
    lam = ctx.client("lambda")
    name = _layer_name(ctx)
    for i in range(3):
        lam.publish_layer_version(LayerName=name, Content={"ZipFile": _zip({"python/v.py": f"V = {i}\n"})})
    pages, marker = [], None
    for _ in range(6):  # bounded: three pages are expected, six means the marker never ended
        resp = lam.list_layer_versions(LayerName=name, MaxItems=1, **({"Marker": marker} if marker else {}))
        pages.append([lv["Version"] for lv in resp["LayerVersions"]])
        marker = resp.get("NextMarker")
        if not marker:
            break
    # AWS documents no ListLayerVersions order, so any order of the three single pages passes.
    assert pages == [[3], [2], [1]] or sorted(pages) == [[1], [2], [3]], (
        f"MaxItems=1 must page one version at a time, each of 1-3 once; got {pages!r}"
    )
    assert marker is None, "the last page must carry no NextMarker"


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

if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
