"""create-bucket-with-an-unknown-location-type-rejected-and-bucket-not-created."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'create-bucket-with-an-unknown-location-type-rejected-and-bucket-not-created'
GROUP = 'bucket-configuration'
SERVICES = ['s3']


def _remove_bucket(s3, bucket: str) -> None:
    """Empty the bucket of every version and marker, then delete it; an absent bucket is fine."""
    try:
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
            batch = [{"Key": v["Key"], "VersionId": v["VersionId"]}
                     for v in page.get("Versions", []) + page.get("DeleteMarkers", [])]
            if batch:
                s3.delete_objects(Bucket=bucket, Delete={"Objects": batch, "Quiet": True})
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _rejection(fn) -> tuple[str, str]:
    """The (Code, Message) fn() is refused with; raises when fn() succeeds."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"].get("Code"), exc.response["Error"].get("Message")
    raise AssertionError(f"the request was expected to fail but returned {answer!r}")


def _bucket_status(s3, bucket: str) -> int:
    try:
        return s3.head_bucket(Bucket=bucket)["ResponseMetadata"]["HTTPStatusCode"]
    except ClientError as exc:
        return exc.response["ResponseMetadata"]["HTTPStatusCode"]


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateBucket with a Location.Type outside its enum is refused and makes no bucket; the
    same request without the Location element then creates the bucket in the requested Region.
    """
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-cbloc-")
    ctx.on_cleanup(lambda: _remove_bucket(s3, bucket))

    bad = {"LocationConstraint": ctx.region, "Location": {"Type": "Region", "Name": ctx.region}}
    got = _rejection(lambda: s3.create_bucket(Bucket=bucket, CreateBucketConfiguration=bad))
    assert got == ("MalformedXML",
                   "The XML you provided was not well-formed or did not validate against our "
                   "published schema"), (
        f"a Location.Type of 'Region' on CreateBucket answered {got!r}"
    )
    status = _bucket_status(s3, bucket)
    assert status == 404, f"after the refused create, HeadBucket answered HTTP {status!r}"

    s3.create_bucket(Bucket=bucket, CreateBucketConfiguration={"LocationConstraint": ctx.region})
    s3.get_waiter("bucket_exists").wait(Bucket=bucket, WaiterConfig={"Delay": 2, "MaxAttempts": 30})
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    region = s3.get_bucket_location(Bucket=bucket)["LocationConstraint"]
    assert region == ctx.region, f"the bucket made without Location reports region {region!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
