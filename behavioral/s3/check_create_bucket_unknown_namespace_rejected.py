"""create-bucket-unknown-namespace-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-bucket-unknown-namespace-rejected"
GROUP = "bucket-namespace"
SERVICES = ["s3"]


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
    """CreateBucket refuses an x-amz-bucket-namespace value other than global or account-regional
    and creates nothing; the same name with the global namespace is created and holds an object.
    """
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-bktns-")
    # Registered first: a wrongly accepted create must not leak the bucket.
    ctx.on_cleanup(lambda: _drop_bucket(s3, bucket))
    create = {"Bucket": bucket}
    if ctx.region != "us-east-1":  # us-east-1 takes no LocationConstraint
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}

    got = _refusal(lambda: s3.create_bucket(BucketNamespace="regional", **create))
    assert got == (
        "InvalidNamespaceHeader",
        "The x-amz-bucket-namespace header value regional is not valid. Only account-regional"
        " or global is supported.",
    ), (
        f"BucketNamespace 'regional' was refused with {got!r}"
    )

    absent = _refusal(lambda: s3.head_bucket(Bucket=bucket))
    assert absent[0] == "404", f"the refused create left a bucket: HeadBucket gave {absent!r}"

    s3.create_bucket(BucketNamespace="global", **create)
    s3.put_object(Bucket=bucket, Key="probe.txt", Body=b"namespace global")
    body = s3.get_object(Bucket=bucket, Key="probe.txt")["Body"].read()
    assert body == b"namespace global", f"the global-namespace bucket returned {body!r}"
    where = s3.get_bucket_location(Bucket=bucket).get("LocationConstraint")
    expected = None if ctx.region == "us-east-1" else ctx.region
    assert where == expected, f"GetBucketLocation reports {where!r}, expected {expected!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
