"""directory-bucket-delete-with-a-stored-object-rejected."""
from __future__ import annotations

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "directory-bucket-delete-with-a-stored-object-rejected"
GROUP = "validation"
SERVICES = ["s3"]

# Availability Zone IDs that host S3 Express One Zone directory buckets, one per Region.
_ZONE_ID = {
    "us-east-1": "use1-az4",
    "us-east-2": "use2-az1",
    "us-west-2": "usw2-az1",
    "eu-west-1": "euw1-az1",
    "eu-central-1": "euc1-az1",
    "ap-northeast-1": "apne1-az4",
}

def _refused(fn):
    """The (code, message) ``fn`` is refused with; raises when it succeeds."""
    try:
        answer = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err.get("Code"), err.get("Message")
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _remove_bucket(admin, bucket):
    try:
        admin.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _remove_key(data, bucket, key):
    try:
        data.delete_object(Bucket=bucket, Key=key)
    except ClientError as exc:
        if exc.response["Error"]["Code"] not in ("NoSuchBucket", "NoSuchKey"):
            raise


def _bucket_names(admin):
    pages = admin.get_paginator("list_directory_buckets").paginate()
    return {b["Name"] for page in pages for b in page.get("Buckets", [])}


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "concern:data-plane", "dp:api", "plane:control", "plane:data")
def run(ctx) -> None:
    """DeleteBucket on a directory bucket that still stores an object is refused BucketNotEmpty and
    the object stays readable; once the object is deleted, the same DeleteBucket succeeds.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/directory-bucket-delete.html
    """
    zone = _ZONE_ID.get(ctx.region)
    assert zone, f"no directory-bucket zone ID listed for region {ctx.region!r}"
    admin = ctx.client("s3", config=Config(s3={"disable_s3_express_session_auth": True}))
    data = ctx.client("s3")
    bucket = f"{ctx.unique_name('sim2real-dbfull-')}--{zone}--x-s3"
    key = "reports/2024/summary.csv"
    payload = b"region,total\nwest,42\n"

    admin.create_bucket(
        Bucket=bucket,
        CreateBucketConfiguration={
            "Location": {"Type": "AvailabilityZone", "Name": zone},
            "Bucket": {"Type": "Directory", "DataRedundancy": "SingleAvailabilityZone"},
        },
    )
    ctx.on_cleanup(lambda: _remove_bucket(admin, bucket))
    data.put_object(Bucket=bucket, Key=key, Body=payload)
    ctx.on_cleanup(lambda: _remove_key(data, bucket, key))

    got = _refused(lambda: admin.delete_bucket(Bucket=bucket))
    code, message = got
    assert code == "BucketNotEmpty", f"DeleteBucket on a bucket holding one object answered {got!r}"
    assert message == "The bucket you tried to delete is not empty", f"the refusal's message was {message!r}"

    assert bucket in _bucket_names(admin), "the refused DeleteBucket removed the bucket from ListDirectoryBuckets"
    kept = data.get_object(Bucket=bucket, Key=key)["Body"].read()
    assert kept == payload, f"after the refused delete the object read {kept!r}, expected {payload!r}"

    data.delete_object(Bucket=bucket, Key=key)
    listing = data.list_objects_v2(Bucket=bucket)
    assert listing.get("KeyCount") == 0, f"the emptied bucket still lists {listing.get('Contents')!r}"
    admin.delete_bucket(Bucket=bucket)

    # A deleted bucket may stay listed for a while, but it serves no further request.
    ctx.on_cleanup(lambda: _remove_key(data, bucket, "after-delete.txt"))
    gone_code, gone_message = _refused(lambda: data.put_object(Bucket=bucket, Key="after-delete.txt", Body=b"x"))
    assert gone_code == "NoSuchBucket", f"a write to the deleted bucket answered code {gone_code!r}"
    assert gone_message == "The specified bucket does not exist.", (
        f"a write to the deleted bucket answered message {gone_message!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
