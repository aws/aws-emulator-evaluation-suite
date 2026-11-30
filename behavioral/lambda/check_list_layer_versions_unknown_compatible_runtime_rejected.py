"""list-layer-versions-unknown-compatible-runtime-rejected."""
from __future__ import annotations

import io
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-layer-versions-unknown-compatible-runtime-rejected"
GROUP = "layers"
SERVICES = ["lambda"]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that raises unless the error is one of ``not_found``."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; a success raises AssertionError."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {result!r}")


def _layer_zip() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("python/greeting.py", "MESSAGE = 'hello from a layer'\n")
    return buf.getvalue()


def _versions(lam, layer: str, **filters) -> list[int]:
    out: list[int] = []
    for page in lam.get_paginator("list_layer_versions").paginate(LayerName=layer, **filters):
        out.extend(v["Version"] for v in page["LayerVersions"])
    return sorted(out)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """ListLayerVersions refuses a CompatibleRuntime outside the Runtime enum, while a listed
    runtime filters the layer's versions to the one declaring it and another listed runtime to none.
    """
    lam = ctx.client("lambda")
    layer = ctx.unique_name("sim2real-layerrt-")

    published = lam.publish_layer_version(
        LayerName=layer, Description="sim2real runtime filter layer",
        Content={"ZipFile": _layer_zip()}, CompatibleRuntimes=["python3.13"],
    )
    version = published["Version"]
    ctx.on_cleanup(_teardown(
        lambda v=version: lam.delete_layer_version(LayerName=layer, VersionNumber=v),
        "ResourceNotFoundException"))
    assert published["CompatibleRuntimes"] == ["python3.13"], (
        f"the published version declares {published.get('CompatibleRuntimes')!r}"
    )

    bad = "python3.99"
    got = _refusal(lambda: lam.list_layer_versions(LayerName=layer, CompatibleRuntime=bad))
    # The enum set grows as runtimes are added, so its members are graded as a set.
    offered = got[1].rpartition("[")[2].rstrip("]").split(", ")
    assert got == (
        "ValidationException",
        f"1 validation error detected: Value '{bad}' at 'compatibleRuntime' failed to satisfy "
        f"constraint: Member must satisfy enum value set: [{', '.join(offered)}]",
    ), f"CompatibleRuntime={bad!r} was answered {got!r}"
    assert {"python3.13", "nodejs22.x"} <= set(offered) and bad not in offered, (
        f"the refusal's enum set {offered!r} does not list the supported runtimes alone"
    )

    matching = _versions(lam, layer, CompatibleRuntime="python3.13")
    assert matching == [version], (
        f"filtering on python3.13 listed versions {matching!r}, expected [{version}]"
    )
    other = _versions(lam, layer, CompatibleRuntime="nodejs22.x")
    assert other == [], f"filtering on nodejs22.x listed versions {other!r}, expected none"
    unfiltered = _versions(lam, layer)
    assert unfiltered == [version], f"the unfiltered listing is {unfiltered!r}, expected [{version}]"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
