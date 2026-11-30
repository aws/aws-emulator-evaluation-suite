"""deleted-latest-layer-version-unreadable-rejected-and-its-number-never-reissued."""
from __future__ import annotations

import base64
import hashlib
import io
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'deleted-latest-layer-version-unreadable-rejected-and-its-number-never-reissued'
GROUP = 'layers'
SERVICES = ['lambda']


def _layer_zip(text: str) -> bytes:
    """A layer archive carrying one module under python/."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        # A fixed timestamp keeps the archive bytes, and so their digest, reproducible.
        info = zipfile.ZipInfo("python/sim2real_shared.py", date_time=(2020, 1, 1, 0, 0, 0))
        zf.writestr(info, f"VALUE = {text!r}\n")
    return buf.getvalue()


def _b64_sha256(data: bytes) -> str:
    return base64.b64encode(hashlib.sha256(data).digest()).decode()


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; a success is itself a failure."""
    try:
        got = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {got!r}")


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise
    return run_undo


def _listed_versions(lam, layer: str) -> set[int]:
    pages = lam.get_paginator("list_layer_versions").paginate(LayerName=layer)
    return {v["Version"] for page in pages for v in page["LayerVersions"]}


def _poll_listing(lam, layer: str, want: set[int]) -> set[int]:
    """Read ListLayerVersions until it shows exactly ``want``; the listing may trail a write."""
    deadline = time.monotonic() + 60
    while True:
        seen = _listed_versions(lam, layer)
        if seen == want:
            return seen
        if time.monotonic() > deadline:
            raise AssertionError(f"ListLayerVersions showed {sorted(seen)}, expected {sorted(want)}")
        time.sleep(2)


def _publish(ctx, lam, layer: str, text: str) -> dict:
    out = lam.publish_layer_version(
        LayerName=layer, Content={"ZipFile": _layer_zip(text)},
        Description="sim2real layer version", CompatibleRuntimes=["python3.13"],
    )
    ctx.on_cleanup(_teardown(
        lambda n=out["Version"]: lam.delete_layer_version(LayerName=layer, VersionNumber=n),
        "ResourceNotFoundException"))
    return out


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Deleting a layer's newest version makes GetLayerVersion and GetLayerVersionByArn answer 404 for
    it while the older version keeps its content, and the next publish takes a new number, not the freed one.
    """
    lam = ctx.client("lambda")
    layer = ctx.unique_name("sim2real-shared-lib-")

    older = _publish(ctx, lam, layer, "older")
    newer = _publish(ctx, lam, layer, "newer")
    assert newer["Version"] == older["Version"] + 1, (
        f"second publish got version {newer['Version']!r} after {older['Version']!r}"
    )
    assert newer["LayerVersionArn"] == f"{newer['LayerArn']}:{newer['Version']}", (
        "LayerVersionArn is not LayerArn joined with the version number"
    )
    _poll_listing(lam, layer, {older["Version"], newer["Version"]})

    lam.delete_layer_version(LayerName=layer, VersionNumber=newer["Version"])

    gone = ("ResourceNotFoundException", "The resource you requested does not exist.")
    by_number = _refusal(lambda: lam.get_layer_version(LayerName=layer, VersionNumber=newer["Version"]))
    assert by_number == gone, f"GetLayerVersion on the deleted version answered {by_number!r}, expected {gone!r}"
    by_arn = _refusal(lambda: lam.get_layer_version_by_arn(Arn=newer["LayerVersionArn"]))
    assert by_arn == gone, f"GetLayerVersionByArn on the deleted version answered {by_arn!r}, expected {gone!r}"

    kept = lam.get_layer_version(LayerName=layer, VersionNumber=older["Version"])
    assert kept["Content"]["CodeSha256"] == _b64_sha256(_layer_zip("older")), (
        f"the surviving version's CodeSha256 {kept['Content']['CodeSha256']!r} is not its archive's digest"
    )
    assert kept["Content"]["CodeSize"] == len(_layer_zip("older")), (
        f"the surviving version's CodeSize {kept['Content']['CodeSize']!r} is not its archive's length"
    )
    _poll_listing(lam, layer, {older["Version"]})

    reissued = _publish(ctx, lam, layer, "after-delete")
    assert reissued["Version"] == newer["Version"] + 1, (
        f"the publish after deleting version {newer['Version']} got {reissued['Version']!r}, "
        f"expected {newer['Version'] + 1} (a freed number is never reused)"
    )
    _poll_listing(lam, layer, {older["Version"], reissued["Version"]})
    still_gone = _refusal(lambda: lam.get_layer_version(LayerName=layer, VersionNumber=newer["Version"]))
    assert still_gone == gone, f"the deleted version reappeared after a new publish: {still_gone!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
