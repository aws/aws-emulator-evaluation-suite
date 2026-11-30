"""deploy-bucket-singular-noncurrent-version-transition-reaches-s3-but-not-the-resource-read."""
from __future__ import annotations

import json

from behavioral_harness import tags

CHECK = "deploy-bucket-singular-noncurrent-version-transition-reaches-s3-but-not-the-resource-read"
GROUP = "deploy"
SERVICES = ["cloudformation", "s3"]


def _remove_stack(cfn, stack: str) -> None:
    """Delete the stack and block until CloudFormation reports it gone."""
    cfn.delete_stack(StackName=stack)
    cfn.get_waiter("stack_delete_complete").wait(
        StackName=stack, WaiterConfig={"Delay": 2, "MaxAttempts": 150}
    )


@tags("axis:happy-path", "cap:c3", "concern:deploy", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """A deprecated singular NoncurrentVersionTransition in a bucket template becomes the bucket's
    noncurrent transition in S3, while CloudFormation's own read of the resource never returns it.
    """
    cfn = ctx.client("cloudformation")
    s3 = ctx.client("s3")
    stack = ctx.unique_name("sim2real-xsvc-nvtstk-")
    bucket = ctx.unique_name("sim2real-xsvc-nvtbkt-")

    rule = {
        "Id": "age-out-old-versions",
        "Status": "Enabled",
        "Prefix": "ledger/",
        "NoncurrentVersionTransition": {"StorageClass": "GLACIER", "TransitionInDays": 45},
    }
    template = {
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "Archive": {"Type": "AWS::S3::Bucket", "Properties": {
                "BucketName": bucket,
                "VersioningConfiguration": {"Status": "Enabled"},
                "LifecycleConfiguration": {"Rules": [rule]},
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

    physical = cfn.describe_stack_resource(
        StackName=stack, LogicalResourceId="Archive"
    )["StackResourceDetail"]["PhysicalResourceId"]
    assert physical == bucket, f"the bucket resource's physical id was {physical!r}"

    rules = s3.get_bucket_lifecycle_configuration(Bucket=bucket)["Rules"]
    mine = [r for r in rules if r.get("ID") == "age-out-old-versions"]
    assert len(mine) == 1, f"S3 holds {len(rules)} rule(s) and none or several with the id: {rules!r}"
    landed = mine[0]
    assert landed.get("NoncurrentVersionTransitions") == [
        {"NoncurrentDays": 45, "StorageClass": "GLACIER"}
    ], f"S3 noncurrent transitions were {landed.get('NoncurrentVersionTransitions')!r}"
    assert landed.get("Filter") == {"Prefix": "ledger/"}, (
        f"S3 rule filter was {landed.get('Filter')!r}, expected the template's ledger/ prefix"
    )

    drift = cfn.detect_stack_resource_drift(
        StackName=stack, LogicalResourceId="Archive"
    )["StackResourceDrift"]
    assert drift["StackResourceDriftStatus"] == "IN_SYNC", (
        f"drift status {drift['StackResourceDriftStatus']!r} with differences "
        f"{drift.get('PropertyDifferences')!r}"
    )
    assert drift["PropertyDifferences"] == [], (
        f"a write-only property produced differences: {drift['PropertyDifferences']!r}"
    )
    for side in ("ExpectedProperties", "ActualProperties"):
        props = json.loads(drift[side])
        read_rules = props["LifecycleConfiguration"]["Rules"]
        assert isinstance(read_rules, list) and len(read_rules) == 1, (
            f"{side} lifecycle rules were {read_rules!r}, expected the one template rule"
        )
        assert read_rules[0] == {"Id": "age-out-old-versions", "Prefix": "ledger/",
                                 "Status": "Enabled"}, (
            f"{side} rule was {read_rules[0]!r}; the write-only noncurrent transition must be "
            f"absent while Id, Prefix and Status remain"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
