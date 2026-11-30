"""bucket-location-omits-constraint-for-us-east-1."""
from __future__ import annotations

from behavioral_harness import tags

CHECK = "bucket-location-omits-constraint-for-us-east-1"
GROUP = "environment-fidelity"
SERVICES = ["s3"]


@tags("axis:happy-path", "concern:representation", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """GetBucketLocation answers a real bucket with the sentinel encoding (absent for us-east-1, the
    literal name otherwise), and rejects a bucket that never existed with NoSuchBucket from every
    region's client, including us-east-1's own.
    """
    other = _other_region(ctx)
    here = _bucket_in(ctx, ctx.region, "sim2real-scn-local-")
    missing = ctx.unique_name("sim2real-scn-missing-")

    home_client = ctx.client("s3", region=ctx.region)
    foreign_client = ctx.client("s3", region=other)
    east_client = ctx.client("s3", region="us-east-1")

    # positive control: the real bucket answers per the sentinel contract from its own region
    resp = home_client.get_bucket_location(Bucket=here)
    expected = None if ctx.region == "us-east-1" else ctx.region
    assert resp.get("LocationConstraint") == expected, (
        f"the {ctx.region!r} bucket reports LocationConstraint "
        f"{resp.get('LocationConstraint')!r}, expected {expected!r}"
    )

    # a bucket that never existed is NoSuchBucket from every region's client that asks, including
    # us-east-1's — the error path shares GetBucketLocation's cross-region reachability too
    home_code, home_message = _error(lambda: home_client.get_bucket_location(Bucket=missing))
    assert home_code == "NoSuchBucket", f"from {ctx.region!r}, expected NoSuchBucket, got {home_code!r}"
    assert home_message == "The specified bucket does not exist", (
        f"from {ctx.region!r}, expected the exact NoSuchBucket message, got {home_message!r}"
    )

    foreign_code, foreign_message = _error(lambda: foreign_client.get_bucket_location(Bucket=missing))
    assert foreign_code == "NoSuchBucket", f"from {other!r}, expected NoSuchBucket, got {foreign_code!r}"
    assert foreign_message == "The specified bucket does not exist", (
        f"from {other!r}, expected the exact NoSuchBucket message, got {foreign_message!r}"
    )

    east_code, east_message = _error(lambda: east_client.get_bucket_location(Bucket=missing))
    assert east_code == "NoSuchBucket", f"from 'us-east-1', expected NoSuchBucket, got {east_code!r}"
    assert east_message == "The specified bucket does not exist", (
        f"from 'us-east-1', expected the exact NoSuchBucket message, got {east_message!r}"
    )


def _other_region(ctx) -> str:
    """A region that is not the one under test. DERIVED, because the account's region is not fixed and a
    literal would make the cross-region claim vacuous whenever the two happened to match."""
    return "us-west-2" if ctx.region == "us-east-1" else "us-east-1"


def _bucket_in(ctx, region: str, prefix: str) -> str:
    """A bucket in *region*, emptied and deleted on the way out.

    CreateBucketConfiguration must be OMITTED for us-east-1 and PRESENT everywhere else: us-east-1 is
    the API's default location and rejects being named explicitly. That asymmetry is the same one this
    suite grades on the read side.
    """
    s3 = ctx.client("s3", region=region)
    bucket = ctx.unique_name(prefix)
    if region == "us-east-1":
        s3.create_bucket(Bucket=bucket)
    else:
        s3.create_bucket(Bucket=bucket, CreateBucketConfiguration={"LocationConstraint": region})
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    ctx.on_cleanup(lambda: _drop_bucket(ctx, region, bucket))
    return bucket


def _drop_bucket(ctx, region: str, bucket: str) -> None:
    from botocore.exceptions import ClientError

    s3 = ctx.client("s3", region=region)
    try:
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
            objects = [{"Key": v["Key"], "VersionId": v["VersionId"]}
                       for v in (page.get("Versions") or []) + (page.get("DeleteMarkers") or [])]
            if objects:
                s3.delete_objects(Bucket=bucket, Delete={"Objects": objects})
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _error(fn) -> tuple[str, str]:
    """The (code, message) of the ClientError fn() raises. Raises if fn() unexpectedly succeeds."""
    from botocore.exceptions import ClientError

    try:
        result = fn()
    except ClientError as exc:
        err = exc.response.get("Error", {})
        return err.get("Code"), err.get("Message")
    raise AssertionError(f"expected NoSuchBucket, but the call succeeded and returned {result!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
