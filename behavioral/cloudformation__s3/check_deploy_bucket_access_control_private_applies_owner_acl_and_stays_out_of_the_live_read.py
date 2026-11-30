"""deploy-bucket-access-control-private-applies-owner-acl-and-stays-out-of-the-live-read."""

from __future__ import annotations

import json
import time

from behavioral_harness import tags

CHECK = "deploy-bucket-access-control-private-applies-owner-acl-and-stays-out-of-the-live-read"
GROUP = "deploy"
SERVICES = ["cloudformation", "s3"]

_ENDED = ("CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED")


def _acl_template(bucket: str) -> str:
    return json.dumps(
        {
            "AWSTemplateFormatVersion": "2010-09-09",
            "Resources": {
                "Vault": {
                    "Type": "AWS::S3::Bucket",
                    "Properties": {
                        "BucketName": bucket,
                        "AccessControl": "Private",
                        "Tags": [{"Key": "sim2real", "Value": "access-control"}],
                    },
                }
            },
            "Outputs": {"Read": {"Value": {"Fn::GetAtt": ["Vault", "Arn"]}}},
        }
    )


def _wait_created(cfn, stack_id: str, budget_s: float = 300.0) -> dict:
    """The stack once its create ended, polled for at most ``budget_s``."""
    deadline = time.monotonic() + budget_s
    seen = None
    while time.monotonic() < deadline:
        stack = cfn.describe_stacks(StackName=stack_id)["Stacks"][0]
        seen = stack["StackStatus"]
        if seen in _ENDED:
            return stack
        time.sleep(2.0)
    raise AssertionError(f"stack create still {seen!r} after {budget_s}s")


def _discard(cfn, stack_id: str) -> None:
    cfn.delete_stack(StackName=stack_id)
    cfn.get_waiter("stack_delete_complete").wait(
        StackName=stack_id, WaiterConfig={"Delay": 2, "MaxAttempts": 150}
    )


@tags("axis:happy-path", "cap:c3", "concern:deploy", "concern:representation", "plane:control")
def run(ctx) -> None:
    """AccessControl of a bucket is write-only: Private is accepted at create and S3 then holds
    an owner-only ACL, while a drift read of the bucket's live properties is in sync and carries
    no AccessControl member.
    """
    cfn = ctx.client("cloudformation")
    s3 = ctx.client("s3")
    labels = [{"Key": "sim2real", "Value": CHECK}]

    bucket = ctx.unique_name("sim2real-xsvc-acl-ok-").lower()
    stack_id = cfn.create_stack(
        StackName=ctx.unique_name("sim2real-xsvc-acl-ok-"),
        TemplateBody=_acl_template(bucket),
        Tags=labels,
    )["StackId"]
    ctx.on_cleanup(lambda sid=stack_id: _discard(cfn, sid))
    stack = _wait_created(cfn, stack_id)
    assert stack["StackStatus"] == "CREATE_COMPLETE", f"Private ACL stack ended {stack['StackStatus']!r}"

    acl = s3.get_bucket_acl(Bucket=bucket)
    grants = [(g["Grantee"].get("Type"), g["Grantee"].get("ID"), g["Permission"]) for g in acl["Grants"]]
    owner = acl["Owner"]["ID"]
    assert grants == [("CanonicalUser", owner, "FULL_CONTROL")], (
        f"a Private bucket should grant only its owner FULL_CONTROL; grants are {len(grants)} "
        f"of types {[g[0] for g in grants]!r} and permissions {[g[2] for g in grants]!r}"
    )

    drift = cfn.detect_stack_resource_drift(StackName=stack_id, LogicalResourceId="Vault")
    record = drift["StackResourceDrift"]
    assert record["StackResourceDriftStatus"] == "IN_SYNC", (
        f"drift of the untouched bucket is {record['StackResourceDriftStatus']!r}, expected IN_SYNC"
    )
    actual = json.loads(record["ActualProperties"])
    assert actual.get("BucketName") == bucket, (
        f"the live read names bucket {actual.get('BucketName')!r}, expected {bucket!r}"
    )
    assert "AccessControl" not in actual, (
        f"the live read returned AccessControl={actual['AccessControl']!r} for a write-only property"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
