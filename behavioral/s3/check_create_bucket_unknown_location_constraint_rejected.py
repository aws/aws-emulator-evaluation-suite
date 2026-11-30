"""create-bucket-unknown-location-constraint-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-bucket-unknown-location-constraint-rejected"
GROUP = "bucket-placement"
SERVICES = ["s3"]

# Shaped like a Region code but outside the LocationConstraint enum.
_NOWHERE = "xx-nowhere-9"


def _refusal(call):
    """(code, message) of the ClientError ``call`` raises; a success is itself a failure."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"].get("Code"), exc.response["Error"].get("Message")
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _drop_bucket(s3, bucket):
    """Delete every object version and marker, then the bucket; NoSuchBucket means never made."""
    try:
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
            for item in page.get("Versions", []) + page.get("DeleteMarkers", []):
                s3.delete_object(Bucket=bucket, Key=item["Key"], VersionId=item["VersionId"])
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateBucket refuses a LocationConstraint naming no Region and creates nothing, while the
    same name with the endpoint's own Region is created and reports that Region as its location.
    """
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-loccon-")
    # Registered first: a wrongly accepted create must not leak the bucket.
    ctx.on_cleanup(lambda: _drop_bucket(s3, bucket))

    got = _refusal(lambda: s3.create_bucket(
        Bucket=bucket, CreateBucketConfiguration={"LocationConstraint": _NOWHERE}
    ))
    assert got == (
        "IllegalLocationConstraintException",
        f"The {_NOWHERE} location constraint is incompatible for the region specific endpoint"
        " this request was sent to.",
    ), (
        f"LocationConstraint {_NOWHERE!r} was refused with {got!r}"
    )

    absent = _refusal(lambda: s3.head_bucket(Bucket=bucket))
    assert absent[0] == "404", f"the refused create left a bucket: HeadBucket gave {absent!r}"

    create = {"Bucket": bucket}
    if ctx.region != "us-east-1":  # us-east-1 takes no LocationConstraint
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)

    where = s3.get_bucket_location(Bucket=bucket).get("LocationConstraint")
    expected = None if ctx.region == "us-east-1" else ctx.region
    assert where == expected, f"GetBucketLocation reports {where!r}, expected {expected!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
