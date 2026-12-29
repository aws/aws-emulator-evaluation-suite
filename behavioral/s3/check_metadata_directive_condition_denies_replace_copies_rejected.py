"""metadata-directive-condition-denies-replace-copies-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "metadata-directive-condition-denies-replace-copies-rejected"
GROUP = "bucket-policy-conditions"
SERVICES = ["s3"]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises.

    Only the resource's own ``not_found`` codes mean it is gone.
    """

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _rejection(call):
    """The (code, message) ``call`` fails with; raises when the call is accepted."""
    try:
        result = call()
    except ClientError as exc:
        info = exc.response.get("Error", {})
        return info.get("Code"), info.get("Message")
    raise AssertionError(f"expected a refusal, the request was accepted: {result!r}")


def _dismantle(s3, bucket: str) -> None:
    """Remove the policy, the objects and the bucket, in that order."""
    s3.delete_bucket_policy(Bucket=bucket)
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        batch = [{"Key": item["Key"]} for item in page.get("Contents", [])]
        if batch:
            left = s3.delete_objects(Bucket=bucket, Delete={"Objects": batch}).get("Errors", [])
            if left:
                raise AssertionError(f"could not delete every object: {left[:3]!r}")
    s3.delete_bucket(Bucket=bucket)


def _wait_for_deny(ctx, send, cap_s: float = 30.0) -> None:
    """Send ``send(i)`` against fresh throwaway keys until it is refused AccessDenied twice running,
    so the new bucket policy governs the graded copies."""
    left = ctx.time_left()
    limit = cap_s if left is None else max(5.0, min(cap_s, left - 10.0))
    stop = time.monotonic() + limit
    consecutive, i, outcome = 0, 0, None
    while consecutive < 2:
        i += 1
        try:
            outcome = ("accepted", send(i))
            consecutive = 0
        except ClientError as exc:
            outcome = (exc.response["Error"]["Code"], exc.response["Error"].get("Message"))
            consecutive = consecutive + 1 if outcome[0] == "AccessDenied" else 0
        if consecutive < 2:
            if time.monotonic() > stop:
                raise AssertionError(f"policy not enforced within {limit:.0f}s, last: {outcome!r}")
            time.sleep(1.0)


@tags("axis:rejection", "cap:c7", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """A bucket policy denying s3:PutObject when s3:x-amz-metadata-directive is REPLACE refuses a
    copy and an in-place copy that replace metadata; a COPY-directive copy keeps the source's.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/API/API_CopyObject.html
    """
    s3 = ctx.client("s3")
    caller = ctx.client("sts").get_caller_identity()["Arn"]
    bucket = ctx.unique_name("sim2real-behav-mdir-").lower()
    params = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        params["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**params)
    ctx.on_cleanup(_teardown(lambda b=bucket: _dismantle(s3, b), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    s3.put_bucket_policy(Bucket=bucket, Policy=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{
            "Sid": "KeepMetadataOnCopy",
            "Effect": "Deny",
            "Principal": {"AWS": ctx.account},
            "Action": "s3:PutObject",
            "Resource": f"arn:aws:s3:::{bucket}/*",
            "Condition": {"StringEquals": {"s3:x-amz-metadata-directive": "REPLACE"}},
        }],
    }))

    source = {"Bucket": bucket, "Key": "source.txt"}
    s3.put_object(Bucket=bucket, Key="source.txt", Body=b"original", ContentType="text/plain",
                  Metadata={"stage": "draft"})
    _wait_for_deny(ctx, lambda i: s3.copy_object(
        Bucket=bucket, Key=f"warmup/{i}", CopySource=source, MetadataDirective="REPLACE"))

    def denied(key: str):
        return ("AccessDenied",
                f"User: {caller} is not authorized to perform: s3:PutObject on resource: "
                f'"arn:aws:s3:::{bucket}/{key}" with an explicit deny in a resource-based policy')

    got = _rejection(lambda: s3.copy_object(
        Bucket=bucket, Key="copy.txt", CopySource=source, MetadataDirective="REPLACE",
        Metadata={"stage": "final"}, ContentType="application/json"))
    assert got == denied("copy.txt"), f"a REPLACE copy was answered {got!r}"
    absent = _rejection(lambda: s3.head_object(Bucket=bucket, Key="copy.txt"))
    assert absent[0] == "404", f"the refused copy created its destination: {absent!r}"

    got = _rejection(lambda: s3.copy_object(
        Bucket=bucket, Key="source.txt", CopySource=source, MetadataDirective="REPLACE",
        Metadata={"stage": "final"}))
    assert got == denied("source.txt"), f"an in-place REPLACE copy was answered {got!r}"
    kept = s3.head_object(Bucket=bucket, Key="source.txt")
    assert kept["Metadata"] == {"stage": "draft"}, (
        f"the refused in-place copy changed the source metadata to {kept['Metadata']!r}")

    s3.copy_object(Bucket=bucket, Key="copy.txt", CopySource=source, MetadataDirective="COPY")
    copied = s3.head_object(Bucket=bucket, Key="copy.txt")
    seen = (copied["Metadata"], copied["ContentType"])
    assert seen == ({"stage": "draft"}, "text/plain"), (
        f"the COPY-directive copy carries {seen!r}, expected the source's metadata and type")
    body = s3.get_object(Bucket=bucket, Key="copy.txt")["Body"].read()
    assert body == b"original", f"the allowed copy reads back as {body!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
