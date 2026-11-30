"""layer-three-architectures-rejected."""
from __future__ import annotations

import io
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "layer-three-architectures-rejected"
GROUP = "layers"
SERVICES = ["lambda"]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; a success raises with what came back."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {result!r}")


def _layer_zip() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("python/greeting.py", "WORD = 'hello'\n")
    return buf.getvalue()


def _versions(lam, layer: str) -> list[int]:
    out: list[int] = []
    marker = None
    while True:
        kwargs = {"LayerName": layer}
        if marker:
            kwargs["Marker"] = marker
        page = lam.list_layer_versions(**kwargs)
        out.extend(v["Version"] for v in page["LayerVersions"])
        marker = page.get("NextMarker")
        if not marker:
            return sorted(out)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A layer version declares at most two compatible architectures: three entries are refused
    and publish nothing, while two entries publish version 1 carrying both.
    """
    lam = ctx.client("lambda")
    layer = ctx.unique_name("sim2real-arch-layer-")
    content = {"ZipFile": _layer_zip()}

    three = ["x86_64", "arm64", "x86_64"]
    got = _refusal(lambda: lam.publish_layer_version(
        LayerName=layer, Content=content, Description="sim2real architectures",
        CompatibleArchitectures=three))
    want = (
        "ValidationException",
        f"1 validation error detected: Value '[{', '.join(three)}]' at 'compatibleArchitectures' "
        "failed to satisfy constraint: Member must have length less than or equal to 2",
    )
    assert got == want, f"three architectures answered {got!r}, expected {want!r}"
    assert _versions(lam, layer) == [], (
        f"the refused publish left versions {_versions(lam, layer)!r}"
    )

    made = lam.publish_layer_version(
        LayerName=layer, Content=content, Description="sim2real architectures",
        CompatibleArchitectures=["x86_64", "arm64"])
    number = made["Version"]
    ctx.on_cleanup(_teardown(
        lambda n=number: lam.delete_layer_version(LayerName=layer, VersionNumber=n),
        "ResourceNotFoundException"))
    assert number == 1, f"first accepted publish became version {number!r}, expected 1"

    read = lam.get_layer_version(LayerName=layer, VersionNumber=number)
    assert sorted(read["CompatibleArchitectures"]) == ["arm64", "x86_64"], (
        f"GetLayerVersion lists architectures {read['CompatibleArchitectures']!r}"
    )
    assert _versions(lam, layer) == [1], f"ListLayerVersions shows {_versions(lam, layer)!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
