"""copy-object-replace-tagging-over-length-value-rejected."""
from __future__ import annotations

from urllib.parse import urlencode

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'copy-object-replace-tagging-over-length-value-rejected'
GROUP = 'object-tagging'
SERVICES = ['s3']

_VALUE_INVALID = ("InvalidTag", "The TagValue you have provided is invalid", 400)
_VALUE_LIMIT = 256


def _denial(fn):
    """The (code, message, status) of the error ``fn`` raises; if it succeeds, AssertionError."""
    try:
        resp = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err["Message"], exc.response["ResponseMetadata"]["HTTPStatusCode"]
    raise AssertionError(f"the copy should have been refused but returned {resp!r}")


def _keys_under(s3, bucket: str, prefix: str) -> list:
    """Every object key under ``prefix``, across all pages."""
    found = []
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket, Prefix=prefix):
        found += [o["Key"] for o in page.get("Contents", [])]
    return found


def _remove_bucket(s3, bucket: str) -> None:
    """Delete each object version, then the bucket; NoSuchBucket means it is already gone."""
    try:
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
            for obj in page.get("Versions", []) + page.get("DeleteMarkers", []):
                s3.delete_object(Bucket=bucket, Key=obj["Key"], VersionId=obj["VersionId"])
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:data-plane", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """CopyObject with TaggingDirective REPLACE and a 257-character tag value is refused InvalidTag
    and writes no copy; a 256-character value copies the bytes and leaves the source's tags alone.
    """
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-copy-tagval-")
    loc = {} if ctx.region == "us-east-1" else {
        "CreateBucketConfiguration": {"LocationConstraint": ctx.region}}
    s3.create_bucket(Bucket=bucket, **loc)
    ctx.on_cleanup(lambda: _remove_bucket(s3, bucket))

    source_key = "originals/invoice-17.json"
    source_bytes = b'{"invoice": 17, "amount": "12.50"}'
    s3.put_object(Bucket=bucket, Key=source_key, Body=source_bytes, Tagging="tier=gold")
    target_key = "copies/invoice-17.json"
    source = {"Bucket": bucket, "Key": source_key}

    got = _denial(lambda: s3.copy_object(
        Bucket=bucket, Key=target_key, CopySource=source, TaggingDirective="REPLACE",
        Tagging=urlencode({"note": "v" * (_VALUE_LIMIT + 1)})))
    assert got == _VALUE_INVALID, (
        f"a {_VALUE_LIMIT + 1}-character tag value gave {got!r}, expected {_VALUE_INVALID!r}")
    assert _keys_under(s3, bucket, "copies/") == [], "the refused copy wrote a destination object"

    longest = "v" * _VALUE_LIMIT
    s3.copy_object(Bucket=bucket, Key=target_key, CopySource=source, TaggingDirective="REPLACE",
                   Tagging=urlencode({"note": longest}))

    copied_tags = s3.get_object_tagging(Bucket=bucket, Key=target_key)["TagSet"]
    assert copied_tags == [{"Key": "note", "Value": longest}], (
        f"the copy's tag set is {copied_tags!r}, expected only the {_VALUE_LIMIT}-character note")
    source_tags = s3.get_object_tagging(Bucket=bucket, Key=source_key)["TagSet"]
    assert source_tags == [{"Key": "tier", "Value": "gold"}], (
        f"replacing the copy's tags changed the source's to {source_tags!r}")
    copied = s3.get_object(Bucket=bucket, Key=target_key)["Body"].read()
    assert copied == source_bytes, f"the copy's bytes are {copied!r}, not the source's"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
