"""deploy-bucket-iso8601-expiration-dates-with-and-without-milliseconds-reach-object-headers."""
from __future__ import annotations

import datetime as dt
import email.utils
import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-bucket-iso8601-expiration-dates-with-and-without-milliseconds-reach-object-headers"
GROUP = "deploy"
SERVICES = ["cloudformation", "s3"]

# Both forms the template's date pattern admits: with and without a three-digit fraction.
_DATES = {
    "with-fraction": ("north/", "2099-12-31T00:00:00.000Z", dt.datetime(2099, 12, 31)),
    "whole-seconds": ("south/", "2098-06-30T00:00:00Z", dt.datetime(2098, 6, 30)),
}


def _remove_stack(cfn, stack: str) -> None:
    """Delete the stack and block until CloudFormation reports it gone."""
    cfn.delete_stack(StackName=stack)
    cfn.get_waiter("stack_delete_complete").wait(
        StackName=stack, WaiterConfig={"Delay": 2, "MaxAttempts": 150}
    )


def _drain(s3, bucket: str) -> None:
    """Delete every version left in the bucket; a missing bucket is already clean."""
    try:
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
            batch = [{"Key": v["Key"], "VersionId": v["VersionId"]}
                     for v in page.get("Versions", []) + page.get("DeleteMarkers", [])]
            if batch:
                s3.delete_objects(Bucket=bucket, Delete={"Objects": batch, "Quiet": True})
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _wait_for_header(s3, bucket: str, key: str, *, attempts: int = 10) -> str:
    """Poll the object until the lifecycle configuration reports its expiration."""
    pause = 2.0
    for _ in range(attempts):
        head = s3.head_object(Bucket=bucket, Key=key)
        if head.get("Expiration"):
            return head["Expiration"]
        time.sleep(pause)
        pause = min(pause * 2, 30.0)
    raise AssertionError(f"{key!r} carried no Expiration header after {attempts} reads: {head!r}")


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "concern:deploy",
      "concern:representation", "dp:api", "plane:control", "plane:data")
def run(ctx) -> None:
    """ExpirationDate values in both ISO 8601 UTC forms a bucket template accepts become S3 rule
    dates, and each object under a rule's prefix reports that rule and date in its headers.
    """
    cfn = ctx.client("cloudformation")
    s3 = ctx.client("s3")
    stack = ctx.unique_name("sim2real-xsvc-dtstk-")
    bucket = ctx.unique_name("sim2real-xsvc-dtbkt-")

    rules = [
        {"Id": rule_id, "Status": "Enabled", "Prefix": prefix, "ExpirationDate": text}
        for rule_id, (prefix, text, _) in _DATES.items()
    ]
    template = {
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "Dated": {"Type": "AWS::S3::Bucket", "Properties": {
                "BucketName": bucket,
                "LifecycleConfiguration": {"Rules": rules},
                "Tags": [{"Key": "sim2real", "Value": CHECK}],
            }},
        },
    }
    cfn.create_stack(
        StackName=stack, TemplateBody=json.dumps(template),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda name=stack: _remove_stack(cfn, name))
    cfn.get_waiter("stack_create_complete").wait(
        StackName=stack, WaiterConfig={"Delay": 2, "MaxAttempts": 240}
    )
    ctx.on_cleanup(lambda name=bucket: _drain(s3, name))

    stored = {r["ID"]: r for r in s3.get_bucket_lifecycle_configuration(Bucket=bucket)["Rules"]}
    assert sorted(stored) == sorted(_DATES), f"S3 rule ids were {sorted(stored)!r}"
    for rule_id, (prefix, _, when) in _DATES.items():
        date = stored[rule_id]["Expiration"]["Date"].astimezone(dt.timezone.utc)
        assert date == when.replace(tzinfo=dt.timezone.utc), (
            f"rule {rule_id!r} expires on {date.isoformat()}, expected {when.isoformat()}Z"
        )
        assert stored[rule_id]["Filter"] == {"Prefix": prefix}, (
            f"rule {rule_id!r} filter was {stored[rule_id]['Filter']!r}"
        )

    for rule_id, (prefix, _, _) in _DATES.items():
        s3.put_object(Bucket=bucket, Key=f"{prefix}record.txt", Body=rule_id.encode())
    s3.put_object(Bucket=bucket, Key="east/record.txt", Body=b"outside every rule")

    for rule_id, (prefix, _, when) in _DATES.items():
        header = _wait_for_header(s3, bucket, f"{prefix}record.txt")
        stamp = email.utils.format_datetime(when.replace(tzinfo=dt.timezone.utc), usegmt=True)
        expected = f'expiry-date="{stamp}", rule-id="{rule_id}"'
        assert header == expected, f"{prefix}record.txt Expiration was {header!r}, not {expected!r}"

    outside = s3.head_object(Bucket=bucket, Key="east/record.txt")
    assert "Expiration" not in outside, (
        f"an object under no rule's prefix carried {outside['Expiration']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
