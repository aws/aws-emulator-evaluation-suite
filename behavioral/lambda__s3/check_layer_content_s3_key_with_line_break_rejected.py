"""layer-content-s3-key-with-line-break-rejected."""
from __future__ import annotations

import base64
import hashlib
import io
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "layer-content-s3-key-with-line-break-rejected"
GROUP = "validation"
SERVICES = ["lambda", "s3"]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the named not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refused(fn):
    """(code, message) of the ClientError ``fn`` raises; a call that succeeds raises instead."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the publish was expected to be refused but returned {answer!r}")


def _archive() -> bytes:
    """A one-file layer archive with a fixed timestamp, so its digest is reproducible."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        info = zipfile.ZipInfo("python/keyline_probe.py", date_time=(2021, 6, 1, 0, 0, 0))
        zf.writestr(info, "ORIGIN = 'object key without a line break'\n")
    return buf.getvalue()


def _versions(lam, layer: str) -> list[int]:
    numbers: list[int] = []
    for page in lam.get_paginator("list_layer_versions").paginate(LayerName=layer):
        numbers.extend(v["Version"] for v in page["LayerVersions"])
    return numbers


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """PublishLayerVersion refuses a Content.S3Key holding a line break, which `.*` cannot match,
    and publishes nothing, while the same key with a space instead copies the object's bytes.
    """
    s3 = ctx.client("s3")
    lam = ctx.client("lambda")

    bucket = ctx.unique_name("sim2real-xsvc-keyline-")
    create = {"Bucket": bucket}
    # us-east-1 is the one Region where S3 refuses an explicit LocationConstraint.
    if ctx.region != "us-east-1":
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)
    ctx.on_cleanup(_teardown(lambda: s3.delete_bucket(Bucket=bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    body = _archive()
    broken_key = "archives/layer\nbundle.zip"
    plain_key = "archives/layer bundle.zip"
    for key in (broken_key, plain_key):
        s3.put_object(Bucket=bucket, Key=key, Body=body)
        ctx.on_cleanup(_teardown(lambda k=key: s3.delete_object(Bucket=bucket, Key=k), "NoSuchKey"))

    layer = ctx.unique_name("sim2real-xsvc-keyline-")
    got = _refused(lambda: lam.publish_layer_version(
        LayerName=layer, Content={"S3Bucket": bucket, "S3Key": broken_key},
    ))
    expected = (
        "ValidationException",
        f"1 validation error detected: Value '{broken_key}' at 'content.s3Key' failed to satisfy "
        "constraint: Member must satisfy regular expression pattern: .*",
    )
    assert got == expected, f"a line break in Content.S3Key was answered {got!r}, expected {expected!r}"
    leaked = _versions(lam, layer)
    for number in leaked:
        ctx.on_cleanup(_teardown(
            lambda n=number: lam.delete_layer_version(LayerName=layer, VersionNumber=n),
            "ResourceNotFoundException",
        ))
    assert leaked == [], f"the refused publish still left layer versions {leaked!r}"

    published = lam.publish_layer_version(
        LayerName=layer, Content={"S3Bucket": bucket, "S3Key": plain_key},
    )
    version = published["Version"]
    ctx.on_cleanup(_teardown(
        lambda: lam.delete_layer_version(LayerName=layer, VersionNumber=version),
        "ResourceNotFoundException",
    ))
    assert version == 1, f"the first accepted publish was numbered {version!r}, expected 1"

    content = lam.get_layer_version(LayerName=layer, VersionNumber=version)["Content"]
    digest = base64.b64encode(hashlib.sha256(body).digest()).decode()
    assert content.get("CodeSha256") == digest, (
        f"the layer's CodeSha256 {content.get('CodeSha256')!r} is not the uploaded object's {digest!r}"
    )
    assert content.get("CodeSize") == len(body), (
        f"the layer's CodeSize {content.get('CodeSize')!r} is not the object's {len(body)} bytes"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
