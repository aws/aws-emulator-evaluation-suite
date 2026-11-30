"""layer-publish-unknown-storage-mode-rejected-mints-no-version."""

from __future__ import annotations

import io
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "layer-publish-unknown-storage-mode-rejected-mints-no-version"
GROUP = "layers"
SERVICES = ["lambda"]


def _layer_zip() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("python/storage_probe.py", "MARKER = 'stored-by-copy'\n")
    return buf.getvalue()


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; a success raises AssertionError."""
    try:
        outcome = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, but the call succeeded: {outcome!r}")


def _drop_version(lam, layer: str, version: int):
    """Cleanup deleting one layer version; DeleteLayerVersion is idempotent, so any error raises."""
    return lambda: lam.delete_layer_version(LayerName=layer, VersionNumber=version)


def _versions(lam, layer: str) -> list[int]:
    numbers: list[int] = []
    for page in lam.get_paginator("list_layer_versions").paginate(LayerName=layer):
        numbers.extend(v["Version"] for v in page["LayerVersions"])
    return sorted(numbers)


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """PublishLayerVersion refuses a Content.S3ObjectStorageMode outside COPY and REFERENCE and
    mints nothing: the same upload with COPY then becomes the layer's version 1.
    """
    lam = ctx.client("lambda")
    layer = ctx.unique_name("sim2real-storemode-")
    archive = _layer_zip()

    def publish_unknown_mode():
        minted = lam.publish_layer_version(
            LayerName=layer, Description="sim2real storage mode",
            Content={"ZipFile": archive, "S3ObjectStorageMode": "MOVE"},
        )
        ctx.on_cleanup(_drop_version(lam, layer, minted["Version"]))
        return minted

    got = _refusal(publish_unknown_mode)
    expected = (
        "ValidationException",
        "1 validation error detected: Value 'MOVE' at 'content.s3ObjectStorageMode' failed to "
        "satisfy constraint: Member must satisfy enum value set: [REFERENCE, COPY]",
    )
    assert got == expected, f"S3ObjectStorageMode 'MOVE' was answered {got!r}, expected {expected!r}"

    listed = _versions(lam, layer)
    assert listed == [], f"the refused publish left versions {listed!r}"

    published = lam.publish_layer_version(
        LayerName=layer, Description="sim2real storage mode",
        Content={"ZipFile": archive, "S3ObjectStorageMode": "COPY"},
    )
    ctx.on_cleanup(_drop_version(lam, layer, published["Version"]))
    assert published["Version"] == 1, (
        f"the first accepted publish got version {published['Version']!r}; a refused publish "
        "must not consume a version number"
    )

    fetched = lam.get_layer_version(LayerName=layer, VersionNumber=1)
    assert fetched["Content"]["CodeSize"] == len(archive), (
        f"version 1 stores {fetched['Content']['CodeSize']!r} bytes, the upload was {len(archive)}"
    )
    assert _versions(lam, layer) == [1], f"after one accepted publish: {_versions(lam, layer)!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
