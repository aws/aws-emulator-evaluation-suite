"""bucket-policy-storage-class-condition-put-denied."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "bucket-policy-storage-class-condition-put-denied"
GROUP = "bucket-policy-conditions"
SERVICES = ["s3"]

# A bucket policy change is enforced some seconds after the call returns; no API reports when,
# so the dependent request is retried with a backoff.
_ATTEMPTS = 10
_PAUSE_S = 2.0
_BLOCKED_CLASS = "ONEZONE_IA"
_NEIGHBOUR_CLASS = "STANDARD_IA"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises.

    Only the resource's own ``not_found`` codes mean it is gone (references/cleanup-and-leaks.md).
    """

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _drop_bucket(s3, bucket: str) -> None:
    """Remove the policy, every object, then the bucket itself."""
    s3.delete_bucket_policy(Bucket=bucket)
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        keys = [{"Key": o["Key"]} for o in page.get("Contents") or []]
        if keys:
            s3.delete_objects(Bucket=bucket, Delete={"Objects": keys, "Quiet": True})
    s3.delete_bucket(Bucket=bucket)


def _put_until_refused(s3, bucket: str, key: str) -> tuple[str, str]:
    """(code, message) of the first refused ONEZONE_IA put; an accepted one is undone and retried."""
    for n in range(_ATTEMPTS):
        try:
            s3.put_object(Bucket=bucket, Key=key, Body=b"blocked", StorageClass=_BLOCKED_CLASS)
        except ClientError as exc:
            return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
        s3.delete_object(Bucket=bucket, Key=key)
        time.sleep(min(_PAUSE_S * 2 ** n, 16.0))  # backs off from 2 s
    raise AssertionError(
        f"{_ATTEMPTS} puts with StorageClass={_BLOCKED_CLASS} were all accepted under a Deny "
        f"conditioned on s3:x-amz-storage-class"
    )


def _put_until_accepted(s3, bucket: str, key: str) -> dict:
    """The response of the first accepted ONEZONE_IA put once the Deny is gone."""
    last = None
    for n in range(_ATTEMPTS):
        try:
            return s3.put_object(Bucket=bucket, Key=key, Body=b"allowed", StorageClass=_BLOCKED_CLASS)
        except ClientError as exc:
            last = exc.response["Error"]
            if last["Code"] != "AccessDenied":
                raise
        time.sleep(min(_PAUSE_S * 2 ** n, 16.0))  # backs off from 2 s
    raise AssertionError(f"the put stayed refused after the policy was deleted: {last!r}")


def _head_status(s3, bucket: str, key: str) -> str:
    """The HTTP status code a HeadObject answers, as the error code botocore reports for it."""
    try:
        s3.head_object(Bucket=bucket, Key=key)
    except ClientError as exc:
        return exc.response["Error"]["Code"]
    return "200"


@tags("axis:rejection", "cap:c7", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A bucket-policy Deny on s3:PutObject keyed on s3:x-amz-storage-class refuses only the named
    class: a put asking for STANDARD_IA or no class is stored, a ONEZONE_IA put is AccessDenied.

    Reference: https://docs.aws.amazon.com/service-authorization/latest/reference/list_s3.html
    """
    s3 = ctx.client("s3")
    caller = ctx.client("sts").get_caller_identity()["Arn"]
    partition = caller.split(":")[1]
    bucket = ctx.unique_name("sim2real-scls-").lower()

    create = {"Bucket": bucket}
    # us-east-1 is the one Region where S3 refuses a LocationConstraint naming itself.
    if ctx.region != "us-east-1":
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)
    ctx.on_cleanup(_teardown(lambda: _drop_bucket(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    s3.put_bucket_policy(Bucket=bucket, Policy=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{
            "Sid": "NoOneZoneUploads",
            "Effect": "Deny",
            "Principal": {"AWS": f"arn:{partition}:iam::{ctx.account}:root"},
            "Action": "s3:PutObject",
            "Resource": f"arn:{partition}:s3:::{bucket}/*",
            "Condition": {"StringEquals": {"s3:x-amz-storage-class": _BLOCKED_CLASS}},
        }],
    }))

    denied_key = "archive/onezone.bin"
    code, message = _put_until_refused(s3, bucket, denied_key)
    expected = (
        f"User: {caller} is not authorized to perform: s3:PutObject on resource: "
        f'"arn:{partition}:s3:::{bucket}/{denied_key}" with an explicit deny in a resource-based policy'
    )
    assert (code, message) == ("AccessDenied", expected), (
        f"a ONEZONE_IA put answered {(code, message)!r}, expected {('AccessDenied', expected)!r}"
    )
    absent = _head_status(s3, bucket, denied_key)
    assert absent == "404", f"the refused put left an object behind: HeadObject answered {absent!r}"

    neighbour_key = "archive/standard-ia.bin"
    s3.put_object(Bucket=bucket, Key=neighbour_key, Body=b"neighbour", StorageClass=_NEIGHBOUR_CLASS)
    stored = s3.head_object(Bucket=bucket, Key=neighbour_key)
    assert stored.get("StorageClass") == _NEIGHBOUR_CLASS, (
        f"the STANDARD_IA put is outside the condition and must be stored in that class; "
        f"HeadObject reported {stored.get('StorageClass')!r}"
    )

    plain_key = "archive/default.bin"
    s3.put_object(Bucket=bucket, Key=plain_key, Body=b"plain")
    plain = s3.head_object(Bucket=bucket, Key=plain_key)
    assert "StorageClass" not in plain, (
        f"a put with no storage-class header is STANDARD, which HeadObject omits; got "
        f"{plain.get('StorageClass')!r}"
    )

    s3.delete_bucket_policy(Bucket=bucket)
    _put_until_accepted(s3, bucket, denied_key)
    restored = s3.head_object(Bucket=bucket, Key=denied_key)
    assert restored.get("StorageClass") == _BLOCKED_CLASS, (
        f"with the Deny removed the ONEZONE_IA put must be stored in that class; HeadObject "
        f"reported {restored.get('StorageClass')!r}"
    )
    body = s3.get_object(Bucket=bucket, Key=denied_key)["Body"].read()
    assert body == b"allowed", f"the restored object reads back {body!r}, expected b'allowed'"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
