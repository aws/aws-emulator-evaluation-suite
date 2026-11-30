"""global-namespace-name-owned-in-one-region-rejected-from-another."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "global-namespace-name-owned-in-one-region-rejected-from-another"
GROUP = "bucket-namespace"
SERVICES = ["s3"]

_OWNED = "Your previous request to create the named bucket succeeded and you already own it."


def _time_left(ctx) -> float:
    """Seconds left in the check's budget, or a default outside a runner's budget."""
    left = ctx.time_left()
    return 360.0 if left is None else left


def _refusal(call) -> tuple:
    """(code, HTTP status, message) of the error ``call`` raises; a success fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return (exc.response["Error"]["Code"], exc.response["ResponseMetadata"]["HTTPStatusCode"],
                exc.response["Error"].get("Message"))
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _remove(s3, bucket: str) -> None:
    """Delete every object version and ``bucket``; NoSuchBucket means it is already gone."""
    try:
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
            for entry in (page.get("Versions") or []) + (page.get("DeleteMarkers") or []):
                s3.delete_object(Bucket=bucket, Key=entry["Key"], VersionId=entry["VersionId"])
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _create_params(bucket: str, region: str) -> dict:
    params = {"Bucket": bucket}
    if region != "us-east-1":  # us-east-1 takes no LocationConstraint
        params["CreateBucketConfiguration"] = {"LocationConstraint": region}
    return params


def _listed(s3, bucket: str) -> list:
    return [(b["Name"], b.get("BucketRegion"))
            for b in s3.list_buckets(Prefix=bucket, MaxBuckets=10).get("Buckets") or []
            if b["Name"] == bucket]


def _until(ctx, read, what: str):
    """Poll ``read()`` until truthy, bounded by the check's remaining time."""
    deadline = time.monotonic() + max(20.0, min(120.0, _time_left(ctx) - 30.0))
    while True:
        got = read()
        if got:
            return got
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} did not hold before the deadline")
        time.sleep(2.0)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A global-namespace bucket name is unique across Regions: creating it again through another
    Region's endpoint is refused BucketAlreadyOwnedByYou, and that endpoint lists the original Region.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/gpbucketnamespaces.html
    """
    # A second commercial Region: the claim is about a name crossing Regions.
    other = "us-east-2" if ctx.region != "us-east-2" else "us-west-2"
    home = ctx.client("s3")
    away = ctx.client("s3", region=other)
    bucket = ctx.unique_name("sim2real-gns-")
    ctx.on_cleanup(lambda: _remove(home, bucket))

    home.create_bucket(**_create_params(bucket, ctx.region))
    home.put_bucket_tagging(Bucket=bucket,
                            Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    home.put_object(Bucket=bucket, Key="marker.txt", Body=b"home region copy")

    code, status, message = _refusal(lambda: away.create_bucket(**_create_params(bucket, other)))
    assert (code, message) == ("BucketAlreadyOwnedByYou", _OWNED), (
        f"creating an owned name through {other} was answered {code!r}: {message!r}")
    assert status == 409, f"the refusal carried HTTP status {status!r}"

    seen = _until(ctx, lambda: _listed(away, bucket), f"the bucket listing through {other}")
    assert seen == [(bucket, ctx.region)], (
        f"listing through {other} shows {seen!r}; expected the bucket once, in {ctx.region}")
    where = home.get_bucket_location(Bucket=bucket).get("LocationConstraint")
    # GetBucketLocation reports a us-east-1 bucket as a null constraint.
    expected = None if ctx.region == "us-east-1" else ctx.region
    assert where == expected, f"the refused create moved the bucket: location {where!r}"
    body = home.get_object(Bucket=bucket, Key="marker.txt")["Body"].read()
    assert body == b"home region copy", f"the bucket's object changed to {body!r}"

    _remove(home, bucket)
    gone = _until(ctx, lambda: not _listed(away, bucket), f"the deleted name leaving {other}'s list")
    assert gone, "the deleted bucket is still listed"
    head = _refusal(lambda: home.head_bucket(Bucket=bucket))
    assert head[:2] == ("404", 404), f"HeadBucket of the deleted name gave {head!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
