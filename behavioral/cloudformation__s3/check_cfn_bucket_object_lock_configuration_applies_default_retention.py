"""cfn-bucket-object-lock-configuration-applies-default-retention."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "cfn-bucket-object-lock-configuration-applies-default-retention"
GROUP = "deploy"
SERVICES = ["cloudformation", "s3"]


def _wait(cf, stack_id: str, budget_s: float = 600.0) -> dict:
    """The stack once it leaves every *_IN_PROGRESS state."""
    deadline = time.monotonic() + budget_s
    while True:
        stack = cf.describe_stacks(StackName=stack_id)["Stacks"][0]
        if not stack["StackStatus"].endswith("_IN_PROGRESS"):
            return stack
        if time.monotonic() > deadline:
            raise AssertionError(f"stack still {stack['StackStatus']!r} after {budget_s}s")
        time.sleep(4)


def _empty_versions(s3, bucket: str) -> None:
    """Delete every version and marker; GOVERNANCE retention is bypassed by the owner."""
    try:
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
            for item in page.get("Versions", []) + page.get("DeleteMarkers", []):
                s3.delete_object(Bucket=bucket, Key=item["Key"], VersionId=item["VersionId"],
                                 BypassGovernanceRetention=True)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _delete_stack(cf, s3, stack_id: str, bucket_ref: list):
    def run_delete() -> None:
        if bucket_ref:
            _empty_versions(s3, bucket_ref[0])
        cf.delete_stack(StackName=stack_id)
        status = _wait(cf, stack_id)["StackStatus"]
        if status != "DELETE_COMPLETE":
            raise AssertionError(f"stack delete ended {status!r}")
    return run_delete


_TEMPLATE = json.dumps({
    "AWSTemplateFormatVersion": "2010-09-09",
    "Resources": {"Bucket": {"Type": "AWS::S3::Bucket", "Properties": {
        "ObjectLockEnabled": True,
        "VersioningConfiguration": {"Status": "Enabled"},
        "ObjectLockConfiguration": {
            "ObjectLockEnabled": "Enabled",
            "Rule": {"DefaultRetention": {"Mode": "GOVERNANCE", "Days": 1}},
        },
    }}},
    "Outputs": {"Name": {"Value": {"Ref": "Bucket"}}},
})


@tags("axis:happy-path", "cap:c3", "concern:deploy", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A bucket deployed with ObjectLockEnabled and a GOVERNANCE 1-day default retention reports
    that Object Lock configuration, and an object written without lock headers inherits it.

    Reference: https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-properties-s3-bucket-objectlockconfiguration.html
    """
    cf = ctx.client("cloudformation")
    s3 = ctx.client("s3")
    stack_name = ctx.unique_name("sim2real-behav-cfnol-")
    bucket_ref: list = []
    stack_id = cf.create_stack(StackName=stack_name, TemplateBody=_TEMPLATE,
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["StackId"]
    ctx.on_cleanup(_delete_stack(cf, s3, stack_id, bucket_ref))
    stack = _wait(cf, stack_id)
    assert stack["StackStatus"] == "CREATE_COMPLETE", f"create ended {stack['StackStatus']!r}"
    bucket = {o["OutputKey"]: o["OutputValue"] for o in stack["Outputs"]}["Name"]
    bucket_ref.append(bucket)

    try:
        lock = s3.get_object_lock_configuration(Bucket=bucket)["ObjectLockConfiguration"]
    except ClientError as exc:
        raise AssertionError(
            f"GetObjectLockConfiguration on the deployed bucket was refused "
            f"{exc.response['Error']['Code']!r}: the template's ObjectLockEnabled was not applied"
        ) from exc
    assert lock.get("ObjectLockEnabled") == "Enabled", f"ObjectLockEnabled read back {lock!r}"
    retention = lock.get("Rule", {}).get("DefaultRetention")
    assert retention == {"Mode": "GOVERNANCE", "Days": 1}, f"DefaultRetention read back {retention!r}"

    s3.put_object(Bucket=bucket, Key="locked.txt", Body=b"retained")
    head = s3.head_object(Bucket=bucket, Key="locked.txt")
    assert head.get("ObjectLockMode") == "GOVERNANCE", (
        f"an object written to the deployed bucket carries ObjectLockMode {head.get('ObjectLockMode')!r}, "
        "expected the template's GOVERNANCE default"
    )
    assert head.get("ObjectLockRetainUntilDate") is not None, "the object carries no retain-until date"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
