"""put-object-tagging-exact-duplicate-key-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "put-object-tagging-exact-duplicate-key-rejected"
GROUP = "object-tagging"
SERVICES = ["s3"]

_ORIGINAL = [{"Key": "Team", "Value": "core"}]
_DUPLICATE = [{"Key": "Region", "Value": "north"}, {"Key": "Region", "Value": "south"}]
_CASE_VARIANT = [{"Key": "Region", "Value": "north"}, {"Key": "region", "Value": "south"}]
_MESSAGE = "Cannot provide multiple Tags with the same key"


def _bucket(ctx, s3) -> str:
    """A fresh bucket in ctx.region whose teardown empties it first."""
    name = ctx.unique_name("sim2real-tagdup-")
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


def _refusal(fn) -> tuple:
    """(code, message) of the error ``fn`` raises; an unexpected success raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the call was expected to be refused but succeeded: {result!r}")


def _tag_set(s3, bucket: str, key: str) -> list:
    """The object's tags as sorted (key, value) pairs."""
    return sorted((t["Key"], t["Value"]) for t in
                  s3.get_object_tagging(Bucket=bucket, Key=key)["TagSet"])


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A tag set naming one key twice is refused InvalidTag and leaves the old tags in place, while
    the same set with the second key differing only in case is accepted as two tags.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/object-tagging.html
    """
    s3 = ctx.client("s3")
    bucket = _bucket(ctx, s3)
    key = "reports/summary.csv"
    s3.put_object(Bucket=bucket, Key=key, Body=b"a,b\n1,2\n")

    s3.put_object_tagging(Bucket=bucket, Key=key, Tagging={"TagSet": _ORIGINAL})
    original = sorted((t["Key"], t["Value"]) for t in _ORIGINAL)
    assert _tag_set(s3, bucket, key) == original, "the control tag set did not land"

    got = _refusal(lambda: s3.put_object_tagging(
        Bucket=bucket, Key=key, Tagging={"TagSet": _DUPLICATE}))
    assert got == ("InvalidTag", _MESSAGE), (
        f"a tag set naming 'Region' twice gave {got!r}, expected ('InvalidTag', {_MESSAGE!r})"
    )
    after = _tag_set(s3, bucket, key)
    assert after == original, f"the refused write changed the tags from {original!r} to {after!r}"

    s3.put_object_tagging(Bucket=bucket, Key=key, Tagging={"TagSet": _CASE_VARIANT})
    variant = sorted((t["Key"], t["Value"]) for t in _CASE_VARIANT)
    landed = _tag_set(s3, bucket, key)
    assert landed == variant, f"the case-variant tag set read back {landed!r}, expected {variant!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
