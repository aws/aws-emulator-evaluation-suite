"""create-bucket-tag-with-an-empty-key-rejected-and-bucket-not-created."""
from __future__ import annotations

import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'create-bucket-tag-with-an-empty-key-rejected-and-bucket-not-created'
GROUP = 'bucket-tagging'
SERVICES = ['s3']


def _remove_bucket(s3, bucket: str) -> None:
    """Delete every object version and delete marker, then the bucket; gone already is fine."""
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


def _refused(fn) -> tuple[str, str]:
    """(code, message) of the refusal fn() draws; a success raises with what was returned."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"].get("Code"), exc.response["Error"].get("Message")
    raise AssertionError(f"expected a refusal, the call succeeded: {answer!r}")


def _head_status(s3, bucket: str) -> int:
    try:
        return s3.head_bucket(Bucket=bucket)["ResponseMetadata"]["HTTPStatusCode"]
    except ClientError as exc:
        return exc.response["ResponseMetadata"]["HTTPStatusCode"]


def _tags_until(s3, bucket: str, want: dict, budget_s: float = 60.0) -> dict:
    """Poll GetBucketTagging until it equals `want`; raise with the last read at the deadline."""
    deadline = time.monotonic() + budget_s
    seen = {t["Key"]: t["Value"] for t in s3.get_bucket_tagging(Bucket=bucket)["TagSet"]}
    while seen != want and time.monotonic() < deadline:
        time.sleep(2.0)
        seen = {t["Key"]: t["Value"] for t in s3.get_bucket_tagging(Bucket=bucket)["TagSet"]}
    assert seen == want, f"the bucket created with a one-character key carries tags {seen!r}"
    return seen


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A CreateBucket tag whose key is empty is refused and no bucket is made, while the same
    request with a one-character key, the shortest legal key, creates the bucket with its tags.
    """
    s3 = ctx.client("s3")
    # The SDK enforces the key's minimum length itself; switch that off so S3 decides.
    unchecked = ctx.client("s3", config=Config(parameter_validation=False))
    bucket = ctx.unique_name("sim2real-ctagkey-")
    where = {"LocationConstraint": ctx.region}
    ctx.on_cleanup(lambda: _remove_bucket(s3, bucket))

    bad_tags = [{"Key": "", "Value": "teal"}, {"Key": "sim2real", "Value": CHECK}]
    got = _refused(lambda: unchecked.create_bucket(
        Bucket=bucket, CreateBucketConfiguration={**where, "Tags": bad_tags}))
    assert got == ("InvalidTag", "The TagKey you have provided is invalid"), (
        f"an empty tag key on CreateBucket answered {got!r}"
    )
    status = _head_status(s3, bucket)
    assert status == 404, f"after the refused create, HeadBucket answered HTTP {status!r}, not 404"

    good_tags = [{"Key": "c", "Value": "teal"}, {"Key": "sim2real", "Value": CHECK}]
    s3.create_bucket(Bucket=bucket, CreateBucketConfiguration={**where, "Tags": good_tags})
    s3.get_waiter("bucket_exists").wait(Bucket=bucket, WaiterConfig={"Delay": 2, "MaxAttempts": 30})
    _tags_until(s3, bucket, {"c": "teal", "sim2real": CHECK})
    region = s3.get_bucket_location(Bucket=bucket)["LocationConstraint"]
    assert region == ctx.region, f"the created bucket reports region {region!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
