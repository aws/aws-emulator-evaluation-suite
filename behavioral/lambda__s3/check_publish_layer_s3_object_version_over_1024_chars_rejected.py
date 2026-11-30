"""publish-layer-s3-object-version-over-1024-chars-rejected."""
from __future__ import annotations

import io
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "publish-layer-s3-object-version-over-1024-chars-rejected"
GROUP = "layer-content-bounds"
SERVICES = ["lambda", "s3"]

_OBJECT = "layers/dep.zip"


def _layer_zip() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("python/dep_marker.py", "MARK = 'layer'\n")
    return buf.getvalue()


def _failure(fn):
    """What the refused call answered, as ``(code, message)``; a success raises."""
    try:
        reply = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected the publish to be refused; it returned {reply!r}")


def _tolerant(fn, *gone_codes):
    """A delete that is quiet only on the resource's own not-found codes."""
    def go():
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise
    return go


def _purge_bucket(s3, bucket):
    """Delete every object version and delete marker, then the bucket."""
    def go():
        try:
            for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
                entries = page.get("Versions", []) + page.get("DeleteMarkers", [])
                for e in entries:
                    s3.delete_object(Bucket=bucket, Key=e["Key"], VersionId=e["VersionId"])
            s3.delete_bucket(Bucket=bucket)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NoSuchBucket":
                raise
    return go


def _layer_versions(lam, layer):
    return [
        v["Version"]
        for page in lam.get_paginator("list_layer_versions").paginate(LayerName=layer)
        for v in page["LayerVersions"]
    ]


def _drop_layer(lam, layer):
    """Delete every version the layer holds when cleanup runs."""
    def go():
        for number in _layer_versions(lam, layer):
            lam.delete_layer_version(LayerName=layer, VersionNumber=number)
    return go


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """PublishLayerVersion refuses a 1025-character Content.S3ObjectVersion as too long, passes a
    1024-character one on to S3, and publishes nothing for either; the object's real version works.
    """
    lam = ctx.client("lambda")
    s3 = ctx.client("s3")

    bucket = ctx.unique_name("sim2real-lov-")
    # us-east-1 is the one Region whose CreateBucket takes no LocationConstraint.
    where = {} if ctx.region == "us-east-1" else {
        "CreateBucketConfiguration": {"LocationConstraint": ctx.region}}
    s3.create_bucket(Bucket=bucket, **where)
    ctx.on_cleanup(_purge_bucket(s3, bucket))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    s3.put_bucket_versioning(Bucket=bucket, VersioningConfiguration={"Status": "Enabled"})
    real_version = s3.put_object(Bucket=bucket, Key=_OBJECT, Body=_layer_zip())["VersionId"]

    layer = ctx.unique_name("sim2real-lov-layer-")
    ctx.on_cleanup(_drop_layer(lam, layer))

    def publish(version_id):
        return lam.publish_layer_version(
            LayerName=layer, CompatibleRuntimes=["python3.13"],
            Content={"S3Bucket": bucket, "S3Key": _OBJECT, "S3ObjectVersion": version_id},
        )

    too_long = "v" * 1025
    got = _failure(lambda: publish(too_long))
    want = ("ValidationException",
            f"1 validation error detected: Value '{too_long}' at 'content.s3ObjectVersion' failed "
            "to satisfy constraint: Member must have length less than or equal to 1024")
    assert got == want, f"a 1025-character S3ObjectVersion gave {got!r}, expected {want!r}"

    at_limit = "v" * 1024
    edge = _failure(lambda: publish(at_limit))
    assert edge[0] != "ValidationException", (
        f"a 1024-character S3ObjectVersion must pass validation; it was refused with {edge!r}"
    )
    assert edge == ("InvalidParameterValueException",
                    "Error occurred while GetObjectVersion. S3 Error Code: InvalidArgument. "
                    "S3 Error Message: Invalid version id specified"), (
        f"a 1024-character S3ObjectVersion naming no version gave {edge!r}"
    )
    assert _layer_versions(lam, layer) == [], (
        f"refused publishes must create no layer version; listed {_layer_versions(lam, layer)!r}"
    )

    published = publish(real_version)
    assert published["Version"] == 1, f"the real object version published {published['Version']!r}"
    fetched = lam.get_layer_version(LayerName=layer, VersionNumber=1)
    assert fetched["Content"]["CodeSize"] == len(_layer_zip()), (
        f"the layer holds {fetched['Content']['CodeSize']} bytes, not the uploaded archive's "
        f"{len(_layer_zip())}"
    )
    assert _layer_versions(lam, layer) == [1], (
        f"after one accepted publish the layer lists {_layer_versions(lam, layer)!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
