"""object-tag-keys-differing-only-in-case-are-distinct-tags."""
from __future__ import annotations

import urllib.parse

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "object-tag-keys-differing-only-in-case-are-distinct-tags"
GROUP = "object-tagging"
SERVICES = ["s3"]

# Three keys that fold to one string case-insensitively, and values that differ only in case.
_AT_WRITE = [("Stage", "Blue"), ("stage", "blue"), ("STAGE", "BLUE")]
_REPLACED = [("Owner", "Ops"), ("owner", "ops")]


def _bucket(ctx, s3) -> str:
    """A fresh bucket in ctx.region whose teardown empties every version first."""
    name = ctx.unique_name("sim2real-tagcase-")
    kwargs = {"Bucket": name}
    # CreateBucket refuses a LocationConstraint naming us-east-1, so it is passed only elsewhere.
    if ctx.region != "us-east-1":
        kwargs["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**kwargs)
    ctx.on_cleanup(lambda b=name: _drop_bucket(s3, b))
    s3.put_bucket_tagging(Bucket=name, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    return name


def _drop_bucket(s3, bucket: str) -> None:
    """Delete every object version and the bucket; only NoSuchBucket counts as already gone."""
    try:
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
            for item in (page.get("Versions") or []) + (page.get("DeleteMarkers") or []):
                s3.delete_object(Bucket=bucket, Key=item["Key"], VersionId=item["VersionId"])
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _pairs(s3, bucket: str, key: str) -> list:
    """The object's tag set as sorted (key, value) pairs."""
    tag_set = s3.get_object_tagging(Bucket=bucket, Key=key)["TagSet"]
    return sorted((t["Key"], t["Value"]) for t in tag_set)


@tags("axis:happy-path", "cap:c1", "concern:data-plane", "concern:representation", "dp:api",
      "plane:control", "plane:data")
def run(ctx) -> None:
    """Object tag keys and values are case sensitive: keys differing only in case are separate tags,
    on the x-amz-tagging header, on PutObjectTagging and through a tag-preserving CopyObject.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/object-tagging.html
    """
    s3 = ctx.client("s3")
    bucket = _bucket(ctx, s3)
    key = "tagged/source.txt"
    body = b"case-sensitive tag keys"

    header = urllib.parse.urlencode(_AT_WRITE)
    s3.put_object(Bucket=bucket, Key=key, Body=body, Tagging=header)

    at_write = _pairs(s3, bucket, key)
    assert at_write == sorted(_AT_WRITE), (
        f"tags written with the object came back as {at_write!r}, expected {sorted(_AT_WRITE)!r}"
    )
    got = s3.get_object(Bucket=bucket, Key=key)
    assert got["Body"].read() == body, "the tagged object's bytes did not read back unchanged"
    assert got.get("TagCount") == len(_AT_WRITE), (
        f"GetObject TagCount was {got.get('TagCount')!r}, expected {len(_AT_WRITE)} distinct tags"
    )

    s3.put_object_tagging(
        Bucket=bucket, Key=key,
        Tagging={"TagSet": [{"Key": k, "Value": v} for k, v in _REPLACED]},
    )
    replaced = _pairs(s3, bucket, key)
    assert replaced == sorted(_REPLACED), (
        f"PutObjectTagging left {replaced!r}, expected exactly {sorted(_REPLACED)!r}"
    )
    assert s3.get_object(Bucket=bucket, Key=key).get("TagCount") == len(_REPLACED), (
        "GetObject TagCount does not count the two case-variant keys separately"
    )

    copy_key = "tagged/copy.txt"
    s3.copy_object(Bucket=bucket, Key=copy_key, CopySource={"Bucket": bucket, "Key": key})
    copied = _pairs(s3, bucket, copy_key)
    assert copied == sorted(_REPLACED), (
        f"CopyObject with the default COPY directive carried {copied!r}, "
        f"expected {sorted(_REPLACED)!r}"
    )
    copy_body = s3.get_object(Bucket=bucket, Key=copy_key)["Body"].read()
    assert copy_body == body, f"the copy read back {copy_body!r}, expected {body!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
