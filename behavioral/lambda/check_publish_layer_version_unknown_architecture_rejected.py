"""publish-layer-version-unknown-architecture-rejected."""

from __future__ import annotations

import io
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "publish-layer-version-unknown-architecture-rejected"
GROUP = "layers"
SERVICES = ["lambda"]


def _layer_zip() -> bytes:
    """A minimal layer archive holding one Python module."""
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("python/arch_probe.py", "MARK = 'arch-probe'\n")
    return out.getvalue()


def _refusal(call):
    """``(code, message)`` of the ClientError ``call`` raises; a success raises AssertionError."""
    try:
        answer = call()
    except ClientError as err:
        return err.response["Error"]["Code"], err.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _drop_version(lam, layer: str, number: int):
    """Delete one layer version; a version already gone counts as deleted."""

    def undo() -> None:
        try:
            lam.delete_layer_version(LayerName=layer, VersionNumber=number)
        except ClientError as err:
            if err.response["Error"]["Code"] != "ResourceNotFoundException":
                raise

    return undo


def _versions(lam, layer: str) -> list:
    pages = lam.get_paginator("list_layer_versions").paginate(LayerName=layer)
    return sorted(v["Version"] for page in pages for v in page["LayerVersions"])


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """PublishLayerVersion refuses a CompatibleArchitectures entry outside x86_64 and arm64,
    mints no version for the refused call, and accepts both listed values together.
    """
    lam = ctx.client("lambda")
    layer = ctx.unique_name("sim2real-arch-layer-")
    content = {"ZipFile": _layer_zip()}

    first = lam.publish_layer_version(
        LayerName=layer,
        Description="sim2real architecture probe",
        Content=content,
        CompatibleArchitectures=["x86_64", "arm64"],
    )
    ctx.on_cleanup(_drop_version(lam, layer, first["Version"]))
    assert first["Version"] == 1, f"first published version was {first['Version']!r}, expected 1"
    assert first["CompatibleArchitectures"] == ["x86_64", "arm64"], (
        f"accepted architectures echoed as {first['CompatibleArchitectures']!r}"
    )

    bad = ["x86_64", "riscv64"]
    code, message = _refusal(
        lambda: lam.publish_layer_version(
            LayerName=layer, Content=content, CompatibleArchitectures=bad
        )
    )
    expected = (
        "ValidationException",
        "1 validation error detected: Value '[x86_64, riscv64]' at 'compatibleArchitectures' "
        "failed to satisfy constraint: Member must satisfy constraint: "
        "[Member must satisfy enum value set: [x86_64, arm64], Member must not be null]",
    )
    assert (code, message) == expected, f"refusal was {(code, message)!r}, expected {expected!r}"

    assert _versions(lam, layer) == [1], (
        f"after the refused publish the layer lists versions {_versions(lam, layer)!r}, expected [1]"
    )

    second = lam.publish_layer_version(
        LayerName=layer, Content=content, CompatibleArchitectures=["arm64"]
    )
    ctx.on_cleanup(_drop_version(lam, layer, second["Version"]))
    assert second["Version"] == 2, (
        f"the publish after the refusal minted version {second['Version']!r}, expected 2"
    )
    read = lam.get_layer_version(LayerName=layer, VersionNumber=2)
    assert read["CompatibleArchitectures"] == ["arm64"], (
        f"version 2 reads back architectures {read['CompatibleArchitectures']!r}, expected ['arm64']"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
