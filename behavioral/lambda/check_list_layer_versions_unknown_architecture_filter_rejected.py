"""list-layer-versions-unknown-architecture-filter-rejected."""

from __future__ import annotations

import io
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-layer-versions-unknown-architecture-filter-rejected"
GROUP = "layers"
SERVICES = ["lambda"]

# Hyphenated spelling of the x86_64 enum value: the nearest illegal neighbour.
BAD_ARCH = "x86-64"


def _layer_zip() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("python/arch_probe.py", "MARK = 'arch-filter'\n")
    return buf.getvalue()


def _refusal(call) -> tuple[str, str]:
    """(code, message) of the ClientError ``call`` raises; a success fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _versions(lam, layer: str, **filters) -> list[int]:
    """Every version number ListLayerVersions reports for ``layer`` under ``filters``."""
    found: list[int] = []
    kwargs = dict(LayerName=layer, **filters)
    while True:
        page = lam.list_layer_versions(**kwargs)
        found.extend(v["Version"] for v in page["LayerVersions"])
        if not page.get("NextMarker"):
            return found
        kwargs["Marker"] = page["NextMarker"]


@tags("axis:rejection", "plane:control", "concern:negative-classes", "cap:c3")
def run(ctx) -> None:
    """ListLayerVersions refuses a CompatibleArchitecture outside {x86_64, arm64} with a
    validation error, while the legal values filter an own layer's versions by architecture.
    """
    lam = ctx.client("lambda")
    layer = ctx.unique_name("sim2real-arch-layer-")

    published = lam.publish_layer_version(
        LayerName=layer,
        Description="sim2real architecture filter probe",
        Content={"ZipFile": _layer_zip()},
        CompatibleArchitectures=["x86_64"],
    )
    version = published["Version"]

    def _drop(v=version):
        # DeleteLayerVersion succeeds on a version that is already gone, so any error is real.
        lam.delete_layer_version(LayerName=layer, VersionNumber=v)

    ctx.on_cleanup(_drop)
    assert published["CompatibleArchitectures"] == ["x86_64"], (
        f"published version should declare ['x86_64'], got {published.get('CompatibleArchitectures')!r}"
    )

    # Positive control: the legal neighbour filters, and the other legal value excludes.
    matching = _versions(lam, layer, CompatibleArchitecture="x86_64")
    assert matching == [version], (
        f"x86_64 filter should list exactly version {version}, got {matching!r}"
    )
    other = _versions(lam, layer, CompatibleArchitecture="arm64")
    assert other == [], f"arm64 filter should list no version of an x86_64-only layer, got {other!r}"

    code, message = _refusal(
        lambda: lam.list_layer_versions(LayerName=layer, CompatibleArchitecture=BAD_ARCH)
    )
    expected = (
        "ValidationException",
        f"1 validation error detected: Value '{BAD_ARCH}' at 'compatibleArchitecture' failed to "
        "satisfy constraint: Member must satisfy enum value set: [x86_64, arm64]",
    )
    assert (code, message) == expected, f"unknown architecture filter: expected {expected!r}, got {(code, message)!r}"

    # The refused read changed nothing: the version is still listed, unfiltered and by its value.
    assert _versions(lam, layer) == [version], (
        f"unfiltered listing after the refusal should still be [{version}], got {_versions(lam, layer)!r}"
    )
    described = lam.get_layer_version(LayerName=layer, VersionNumber=version)
    assert described["CompatibleArchitectures"] == ["x86_64"], (
        f"GetLayerVersion should still report ['x86_64'], got {described.get('CompatibleArchitectures')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
