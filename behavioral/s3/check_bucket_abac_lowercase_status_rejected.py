"""bucket-abac-lowercase-status-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "bucket-abac-lowercase-status-rejected"
GROUP = "tagging"
SERVICES = ["s3"]

_LOWER = "enabled"


def _fault(call):
    """``(code, message)`` of the ClientError ``call`` raises; a success fails the check."""
    try:
        outcome = call()
    except ClientError as exc:
        err = exc.response["Error"]
        return err.get("Code"), err.get("Message")
    raise AssertionError(f"the request was expected to be refused but returned {outcome!r}")


def _drop_bucket(s3, bucket: str) -> None:
    """Delete the (empty) bucket; a bucket already gone is fine."""
    try:
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _tag_set(s3, bucket: str) -> dict:
    return {t["Key"]: t["Value"] for t in s3.get_bucket_tagging(Bucket=bucket)["TagSet"]}


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """PutBucketAbac's Status is case-sensitive: 'enabled' is refused and ABAC stays off, so
    PutBucketTagging keeps working; 'Enabled' then turns ABAC on and PutBucketTagging is refused.
    """
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-abac-")
    location = {} if ctx.region == "us-east-1" else {
        "CreateBucketConfiguration": {"LocationConstraint": ctx.region}
    }
    s3.create_bucket(Bucket=bucket, **location)
    ctx.on_cleanup(lambda b=bucket: _drop_bucket(s3, b))

    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "stage", "Value": "one"}]})
    assert _tag_set(s3, bucket) == {"stage": "one"}, f"tags read back {_tag_set(s3, bucket)!r}"

    s3.put_bucket_abac(Bucket=bucket, AbacStatus={"Status": "Disabled"})
    status = s3.get_bucket_abac(Bucket=bucket)["AbacStatus"].get("Status")
    assert status == "Disabled", f"after Status 'Disabled' GetBucketAbac reads {status!r}"

    got = _fault(lambda: s3.put_bucket_abac(Bucket=bucket, AbacStatus={"Status": _LOWER}))
    want = (
        "MalformedXML",
        "The XML you provided was not well-formed or did not validate against our published schema",
    )
    assert got == want, f"ABAC Status {_LOWER!r} answered {got!r}, expected {want!r}"

    status = s3.get_bucket_abac(Bucket=bucket)["AbacStatus"].get("Status")
    assert status == "Disabled", f"a refused PutBucketAbac left the bucket with ABAC {status!r}"
    # ABAC is still off, so the bucket-tagging API still owns the bucket's tags.
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "stage", "Value": "two"}]})
    assert _tag_set(s3, bucket) == {"stage": "two"}, (
        f"tags after the refused ABAC call read {_tag_set(s3, bucket)!r}, expected stage=two"
    )

    # Legal neighbour: the documented spelling turns ABAC on.
    s3.put_bucket_abac(Bucket=bucket, AbacStatus={"Status": "Enabled"})
    status = s3.get_bucket_abac(Bucket=bucket)["AbacStatus"].get("Status")
    assert status == "Enabled", f"after Status 'Enabled' GetBucketAbac reads {status!r}"

    refused = _fault(lambda: s3.put_bucket_tagging(
        Bucket=bucket, Tagging={"TagSet": [{"Key": "stage", "Value": "three"}]},
    ))
    expected = (
        "BadRequest",
        "This S3 general purpose bucket has attribute-based access control (ABAC) enabled. "
        "To add tags to this bucket, initiate a TagResource request. To delete tags from this "
        "bucket, initiate an UntagResource request.",
    )
    assert refused == expected, (
        f"PutBucketTagging on an ABAC-enabled bucket answered {refused!r}, expected {expected!r}"
    )
    assert _tag_set(s3, bucket) == {"stage": "two"}, (
        f"tags after the refused PutBucketTagging read {_tag_set(s3, bucket)!r}, expected stage=two"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
