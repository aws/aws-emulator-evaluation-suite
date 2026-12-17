"""create-trail-key-prefix-outside-the-bucket-policy-grant-rejected."""

from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-trail-key-prefix-outside-the-bucket-policy-grant-rejected"
GROUP = "permissions"
SERVICES = ["cloudtrail", "s3"]

_GRANTED = "granted"
_OTHER = "elsewhere"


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


def _empty_and_delete(s3, bucket: str) -> None:
    """Delete every object version and then the bucket; a missing bucket is already done."""
    try:
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
            doomed = [{"Key": o["Key"], "VersionId": o["VersionId"]}
                      for o in page.get("Versions", []) + page.get("DeleteMarkers", [])]
            if doomed:
                s3.delete_objects(Bucket=bucket, Delete={"Objects": doomed, "Quiet": True})
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _policy(partition: str, bucket: str, account: str, prefixes: list[str]) -> str:
    """The documented CloudTrail bucket policy, granting PutObject only under ``prefixes``."""
    return json.dumps({
        "Version": "2012-10-17",
        "Statement": [
            {"Sid": "TrailAclCheck", "Effect": "Allow",
             "Principal": {"Service": "cloudtrail.amazonaws.com"},
             "Action": "s3:GetBucketAcl", "Resource": f"arn:{partition}:s3:::{bucket}"},
            {"Sid": "TrailWrite", "Effect": "Allow",
             "Principal": {"Service": "cloudtrail.amazonaws.com"},
             "Action": "s3:PutObject",
             "Resource": [f"arn:{partition}:s3:::{bucket}/{p}/AWSLogs/{account}/*" for p in prefixes],
             "Condition": {"StringEquals": {"s3:x-amz-acl": "bucket-owner-full-control"}}},
        ],
    })


def _create_trail(ct, name: str, bucket: str, prefix: str) -> dict:
    """CreateTrail, waiting out a bucket policy write that is not yet visible to CloudTrail."""
    for attempt in range(6):
        try:
            return ct.create_trail(Name=name, S3BucketName=bucket, S3KeyPrefix=prefix,
                                   TagsList=[{"Key": "sim2real", "Value": CHECK}])
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InsufficientS3BucketPolicyException" or attempt == 5:
                raise
            time.sleep(2 ** attempt)
    raise AssertionError("unreachable")


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the ClientError ``fn`` raises; a success raises naming what came back."""
    try:
        out = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected CreateTrail to be refused, but it returned {out!r}")


def _trail_names(ct, names: list[str]) -> set[str]:
    return {t["Name"] for t in ct.describe_trails(trailNameList=names)["trailList"]}


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateTrail refuses an S3KeyPrefix the bucket policy grants CloudTrail no PutObject under,
    while a trail on the granted prefix of the same bucket is accepted; once the policy also grants
    the second prefix, the identical call creates the trail with that prefix.

    Reference: https://docs.aws.amazon.com/awscloudtrail/latest/userguide/create-s3-bucket-policy-for-cloudtrail.html
    """
    ct = ctx.client("cloudtrail")
    s3 = ctx.client("s3")
    caller = ctx.client("sts").get_caller_identity()["Arn"]
    partition = caller.split(":")[1]
    account = ctx.account

    bucket = ctx.unique_name("sim2real-xsvc-ctpfx-").lower()
    create = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)
    ctx.on_cleanup(lambda: _empty_and_delete(s3, bucket))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    s3.put_bucket_policy(Bucket=bucket, Policy=_policy(partition, bucket, account, [_GRANTED]))

    control = ctx.unique_name("sim2real-xsvc-ctpfx-ok-")
    made = _create_trail(ct, control, bucket, _GRANTED)
    ctx.on_cleanup(_teardown(lambda: ct.delete_trail(Name=control), "TrailNotFoundException"))
    assert re.fullmatch(
        rf"arn:{partition}:cloudtrail:{re.escape(ctx.region)}:{account}:trail/{re.escape(control)}",
        made["TrailARN"],
    ), f"control trail ARN has the wrong form: {made['TrailARN']!r}"
    assert (made["S3BucketName"], made["S3KeyPrefix"]) == (bucket, _GRANTED), (
        f"control trail echoed bucket/prefix {made.get('S3BucketName')!r}/{made.get('S3KeyPrefix')!r}"
    )

    subject = ctx.unique_name("sim2real-xsvc-ctpfx-no-")
    ctx.on_cleanup(_teardown(lambda: ct.delete_trail(Name=subject), "TrailNotFoundException"))
    got = _refusal(lambda: ct.create_trail(Name=subject, S3BucketName=bucket, S3KeyPrefix=_OTHER,
                                           TagsList=[{"Key": "sim2real", "Value": CHECK}]))
    # The message names the bucket this run created, so the expected text is built from it.
    assert got == ("InsufficientS3BucketPolicyException",
                   f"Incorrect S3 bucket policy is detected for bucket: {bucket}"), (
        f"a prefix outside the policy grant gave {got!r}"
    )
    assert _trail_names(ct, [subject]) == set(), "the refused trail exists after CreateTrail was refused"
    assert _trail_names(ct, [control]) == {control}, "the control trail is gone after the refusal"

    s3.put_bucket_policy(Bucket=bucket, Policy=_policy(partition, bucket, account, [_GRANTED, _OTHER]))
    made = _create_trail(ct, subject, bucket, _OTHER)
    assert (made["Name"], made["S3KeyPrefix"]) == (subject, _OTHER), (
        f"the identical call after the grant echoed {made.get('Name')!r}/{made.get('S3KeyPrefix')!r}"
    )
    listed = {t["Name"]: t for t in ct.describe_trails(trailNameList=[subject])["trailList"]}
    assert listed.get(subject, {}).get("S3KeyPrefix") == _OTHER, (
        f"DescribeTrails shows {listed!r} for the trail created once the prefix was granted"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
