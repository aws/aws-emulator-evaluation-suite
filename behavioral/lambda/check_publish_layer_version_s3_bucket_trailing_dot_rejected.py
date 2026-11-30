"""publish-layer-version-s3-bucket-trailing-dot-rejected."""
from __future__ import annotations

import base64
import hashlib
import io
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "publish-layer-version-s3-bucket-trailing-dot-rejected"
GROUP = "validation"
SERVICES = ["lambda"]

# A bucket value that is valid in every way except its final character.
_DOTTED_BUCKET = "sim2real-layer-archive."
_ARCHIVE_KEY = "layers/archive.zip"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes count as gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple:
    """``(code, message)`` of the error ``fn`` raises; a success raises AssertionError."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but succeeded: {result!r}")


def _versions(lam, layer_name: str) -> list:
    found = []
    for page in lam.get_paginator("list_layer_versions").paginate(LayerName=layer_name):
        found.extend(v["Version"] for v in page["LayerVersions"])
    return found


def _archive() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("python/archive_note.py", "NOTE = 'layer archive read from S3'\n")
    return buf.getvalue()


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """PublishLayerVersion refuses a Content.S3Bucket ending in a dot and mints no version, while
    the account's own bucket name publishes version 1 holding exactly the archive's bytes.
    """
    lam = ctx.client("lambda")
    s3 = ctx.client("s3")

    bucket = ctx.unique_name("sim2real-lyrsrc-").lower()[:62]
    create = {"Bucket": bucket}
    if ctx.region != "us-east-1":  # us-east-1 refuses an explicit LocationConstraint
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)
    ctx.on_cleanup(_teardown(lambda: s3.delete_bucket(Bucket=bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    archive = _archive()
    s3.put_object(Bucket=bucket, Key=_ARCHIVE_KEY, Body=archive)
    ctx.on_cleanup(_teardown(lambda: s3.delete_object(Bucket=bucket, Key=_ARCHIVE_KEY),
                             "NoSuchKey"))

    layer_name = ctx.unique_name("sim2real-lyrsrc-")
    got = _refusal(lambda: lam.publish_layer_version(
        LayerName=layer_name,
        Content={"S3Bucket": _DOTTED_BUCKET, "S3Key": _ARCHIVE_KEY},
        CompatibleRuntimes=["python3.13"],
    ))
    assert got == ("ValidationException", (
        f"1 validation error detected: Value '{_DOTTED_BUCKET}' at 'content.s3Bucket' failed to "
        "satisfy constraint: Member must satisfy regular expression pattern: "
        "[0-9A-Za-z\\.\\-_]*(?<!\\.)"
    )), f"a trailing-dot S3Bucket was answered {got!r}"
    assert _versions(lam, layer_name) == [], "the refused publish still left a layer version"

    published = lam.publish_layer_version(
        LayerName=layer_name,
        Content={"S3Bucket": bucket, "S3Key": _ARCHIVE_KEY},
        CompatibleRuntimes=["python3.13"],
    )
    version = published["Version"]
    ctx.on_cleanup(_teardown(
        lambda v=version: lam.delete_layer_version(LayerName=layer_name, VersionNumber=v),
        "ResourceNotFoundException"))
    assert version == 1, f"the first accepted publish minted version {version!r}, expected 1"

    read = lam.get_layer_version(LayerName=layer_name, VersionNumber=version)
    want_sha = base64.b64encode(hashlib.sha256(archive).digest()).decode()
    assert read["Content"]["CodeSha256"] == want_sha, (
        f"the layer's CodeSha256 is {read['Content']['CodeSha256']!r}, expected {want_sha!r}"
    )
    assert read["Content"]["CodeSize"] == len(archive), (
        f"the layer's CodeSize is {read['Content']['CodeSize']!r}, expected {len(archive)}"
    )
    assert _versions(lam, layer_name) == [1], (
        f"ListLayerVersions shows {_versions(lam, layer_name)!r}, expected only version 1"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
