"""trail-on-tls-only-bucket-granting-write-under-another-prefix-rejected."""

from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "trail-on-tls-only-bucket-granting-write-under-another-prefix-rejected"
GROUP = "delivery"
SERVICES = ["cloudtrail", "s3"]

# A just-written bucket policy can take a moment to reach CloudTrail's policy check.
_POLICY_ATTEMPTS = 6
_ACCOUNT_ID = r"\d{12}"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, int, str]:
    """(code, HTTP status, message) of the refusal; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], exc.response["ResponseMetadata"]["HTTPStatusCode"], err.get("Message", "")
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _empty_and_delete(s3, bucket: str) -> None:
    for attempt in range(6):
        try:
            for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
                objects = [{"Key": o["Key"]} for o in page.get("Contents", [])]
                if objects:
                    s3.delete_objects(Bucket=bucket, Delete={"Objects": objects})
            s3.delete_bucket(Bucket=bucket)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "NoSuchBucket":
                return
            if code != "BucketNotEmpty" or attempt == 5:
                raise
        time.sleep(2.0 * 2 ** attempt)


def _policy(bucket: str, account: str, trail_arn: str, write_prefix: str) -> str:
    """CloudTrail's two grants under aws:SourceArn, PutObject under ``write_prefix``, and TLS only."""
    return json.dumps({
        "Version": "2012-10-17",
        "Statement": [
            {
                "Sid": "AclCheck",
                "Effect": "Allow",
                "Principal": {"Service": "cloudtrail.amazonaws.com"},
                "Action": "s3:GetBucketAcl",
                "Resource": f"arn:aws:s3:::{bucket}",
                "Condition": {"StringEquals": {"aws:SourceArn": trail_arn}},
            },
            {
                "Sid": "LogWrite",
                "Effect": "Allow",
                "Principal": {"Service": "cloudtrail.amazonaws.com"},
                "Action": "s3:PutObject",
                "Resource": f"arn:aws:s3:::{bucket}/{write_prefix}AWSLogs/{account}/*",
                "Condition": {"StringEquals": {
                    "s3:x-amz-acl": "bucket-owner-full-control",
                    "aws:SourceArn": trail_arn,
                }},
            },
            {
                "Sid": "DenyInsecureTransport",
                "Effect": "Deny",
                "Principal": "*",
                "Action": "s3:*",
                "Resource": [f"arn:aws:s3:::{bucket}", f"arn:aws:s3:::{bucket}/*"],
                "Condition": {"Bool": {"aws:SecureTransport": "false"}},
            },
        ],
    })


@tags(
    "axis:rejection",
    "cap:c7",
    "concern:negative-classes",
    "plane:control",
)
def run(ctx) -> None:
    """On a bucket that denies non-TLS requests, CreateTrail with no key prefix is refused
    InsufficientS3BucketPolicyException while PutObject is granted only under another prefix, and
    creates no trail; once the grant names the trail's own AWSLogs path the identical call succeeds.
    """
    s3 = ctx.client("s3")
    ct = ctx.client("cloudtrail")
    account, region = ctx.account, ctx.region

    bucket = ctx.unique_name("sim2real-xsvc-ctpfx-")
    trail = ctx.unique_name("sim2real-xsvc-ctpfx-")
    trail_arn = f"arn:aws:cloudtrail:{region}:{account}:trail/{trail}"

    create = {"Bucket": bucket}
    if region != "us-east-1":
        create["CreateBucketConfiguration"] = {"LocationConstraint": region}
    s3.create_bucket(**create)
    ctx.on_cleanup(lambda: _empty_and_delete(s3, bucket))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    s3.put_bucket_policy(Bucket=bucket, Policy=_policy(bucket, account, trail_arn, "elsewhere/"))
    ctx.on_cleanup(_teardown(lambda: ct.delete_trail(Name=trail), "TrailNotFoundException"))
    code, status, message = _refusal(lambda: ct.create_trail(Name=trail, S3BucketName=bucket))
    assert (code, status) == ("InsufficientS3BucketPolicyException", 400), (
        f"CreateTrail with PutObject granted only under another prefix answered {(code, status)!r}"
    )
    head = "Incorrect S3 bucket policy is detected for bucket: "
    assert message.startswith(head) and message[len(head) :] == bucket, (
        f"the policy refusal was {message!r}, expected {head!r} + <bucket>"
    )

    code, status, message = _refusal(lambda: ct.get_trail(Name=trail))
    assert (code, status) == ("TrailNotFoundException", 400), (
        f"GetTrail after the refused CreateTrail answered {(code, status)!r}"
    )
    head = f"Unknown trail: {trail} for the user: "
    assert message.startswith(head) and re.fullmatch(_ACCOUNT_ID, message[len(head) :]), (
        f"GetTrail's refusal was {message!r}, expected {head!r} + <account id>"
    )

    s3.put_bucket_policy(Bucket=bucket, Policy=_policy(bucket, account, trail_arn, ""))
    created = None
    for attempt in range(_POLICY_ATTEMPTS):
        try:
            created = ct.create_trail(Name=trail, S3BucketName=bucket)
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InsufficientS3BucketPolicyException":
                raise
            if attempt == _POLICY_ATTEMPTS - 1:
                raise AssertionError(
                    "CreateTrail stayed refused after the grant named the trail's own path: "
                    f"{exc.response['Error']!r}"
                ) from exc
        time.sleep(2.0 * 2 ** attempt)
    assert created["TrailARN"] == trail_arn, f"CreateTrail returned TrailARN {created['TrailARN']!r}"

    read = ct.get_trail(Name=trail)["Trail"]
    assert (read["TrailARN"], read["S3BucketName"]) == (trail_arn, bucket), (
        f"GetTrail reads back {(read['TrailARN'], read['S3BucketName'])!r}"
    )
    assert "S3KeyPrefix" not in read, f"the trail carries S3KeyPrefix {read['S3KeyPrefix']!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
