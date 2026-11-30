"""deploy-cfn-bucket-namespace-is-write-only-in-drift-read."""
from __future__ import annotations

import json

from behavioral_harness import tags

CHECK = "deploy-cfn-bucket-namespace-is-write-only-in-drift-read"
GROUP = "deploy"
SERVICES = ["cloudformation", "s3"]

_LOGICAL = "NamespacedBucket"


def _remove_stack(cfn, stack: str) -> None:
    """Delete the stack and wait until it is gone; a failed delete raises."""
    cfn.delete_stack(StackName=stack)
    cfn.get_waiter("stack_delete_complete").wait(
        StackName=stack, WaiterConfig={"Delay": 2, "MaxAttempts": 150}
    )


@tags("axis:happy-path", "cap:c3", "concern:deploy", "concern:representation", "plane:control")
def run(ctx) -> None:
    """BucketNamespace is accepted when a stack creates a bucket but is write-only: the live read
    behind drift detection omits it, so the bucket reports IN_SYNC with its name read back.
    """
    cfn = ctx.client("cloudformation")
    s3 = ctx.client("s3")
    stack = ctx.unique_name("sim2real-xsvc-bns-")
    bucket = ctx.unique_name("sim2real-xsvc-bns-").lower()

    template = {
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            _LOGICAL: {
                "Type": "AWS::S3::Bucket",
                "Properties": {
                    "BucketName": bucket,
                    "BucketNamespace": "global",
                    "Tags": [{"Key": "sim2real", "Value": CHECK}],
                },
            }
        },
    }
    cfn.create_stack(StackName=stack, TemplateBody=json.dumps(template),
                     Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(lambda name=stack: _remove_stack(cfn, name))
    cfn.get_waiter("stack_create_complete").wait(
        StackName=stack, WaiterConfig={"Delay": 2, "MaxAttempts": 150}
    )

    s3.head_bucket(Bucket=bucket)
    s3.put_object(Bucket=bucket, Key="probe.txt", Body=b"namespace probe")
    ctx.on_cleanup(lambda b=bucket: s3.delete_object(Bucket=b, Key="probe.txt"))
    body = s3.get_object(Bucket=bucket, Key="probe.txt")["Body"].read()
    assert body == b"namespace probe", f"the bucket served {body!r} for the object just written"

    drift = cfn.detect_stack_resource_drift(StackName=stack, LogicalResourceId=_LOGICAL)[
        "StackResourceDrift"
    ]
    actual = json.loads(drift["ActualProperties"])
    expected = json.loads(drift["ExpectedProperties"])
    assert actual.get("BucketName") == bucket, (
        f"the live read gave BucketName {actual.get('BucketName')!r}, expected {bucket!r}"
    )
    assert "BucketNamespace" not in actual, (
        f"the live read returned the write-only BucketNamespace: {sorted(actual)!r}"
    )
    assert "BucketNamespace" not in expected, (
        f"the compared template properties kept the write-only BucketNamespace: {sorted(expected)!r}"
    )
    assert drift["StackResourceDriftStatus"] == "IN_SYNC", (
        f"drift status {drift['StackResourceDriftStatus']!r}, expected 'IN_SYNC'; "
        f"differences {drift.get('PropertyDifferences')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
