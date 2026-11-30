"""cfn-s3-bucket-name-prefix-names-the-bucket-but-is-never-read-back."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "cfn-s3-bucket-name-prefix-names-the-bucket-but-is-never-read-back"
GROUP = "deploy"
SERVICES = ["cloudformation", "s3"]

_LABEL = [{"Key": "sim2real", "Value": CHECK}]
_STACK_DONE = ("CREATE_COMPLETE", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED", "CREATE_FAILED")


def _await_stack(cfn, stack_id: str, budget_s: float = 300.0) -> dict:
    """Poll DescribeStacks until the create settles; return the stack."""
    stop = time.monotonic() + budget_s
    while True:
        stack = cfn.describe_stacks(StackName=stack_id)["Stacks"][0]
        if stack["StackStatus"] in _STACK_DONE:
            return stack
        if time.monotonic() > stop:
            raise AssertionError(f"stack still {stack['StackStatus']!r} after {budget_s}s")
        time.sleep(2)


def _drop_stack(cfn, stack_id: str) -> None:
    """Delete the stack and wait for DELETE_COMPLETE; anything else raises."""
    cfn.delete_stack(StackName=stack_id)
    cfn.get_waiter("stack_delete_complete").wait(
        StackName=stack_id, WaiterConfig={"Delay": 2, "MaxAttempts": 150}
    )


def _purge(s3, bucket: str) -> None:
    """Remove every object version so the stack can delete its bucket."""
    try:
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
            doomed = [
                {"Key": v["Key"], "VersionId": v["VersionId"]}
                for v in page.get("Versions", []) + page.get("DeleteMarkers", [])
            ]
            if doomed:
                s3.delete_objects(Bucket=bucket, Delete={"Objects": doomed, "Quiet": True})
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


@tags("axis:happy-path", "cap:c3", "concern:deploy", "concern:data-plane", "dp:api",
      "plane:control", "plane:data")
def run(ctx) -> None:
    """A bucket declared with BucketNamePrefix gets a name that starts with the prefix and serves
    objects, yet the property is write-only: drift detection reads the bucket without it.
    """
    cfn = ctx.client("cloudformation")
    s3 = ctx.client("s3")
    prefix = ctx.unique_name("sim2real-xsvc-np-")
    body = json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {"Store": {"Type": "AWS::S3::Bucket", "Properties": {
            "BucketNamespace": "account-regional", "BucketNamePrefix": prefix,
            "Tags": _LABEL}}},
        "Outputs": {"Name": {"Value": {"Ref": "Store"}}},
    })
    stack_id = cfn.create_stack(
        StackName=ctx.unique_name("sim2real-xsvc-np-"), TemplateBody=body, Tags=_LABEL
    )["StackId"]
    ctx.on_cleanup(lambda: _drop_stack(cfn, stack_id))
    stack = _await_stack(cfn, stack_id)
    assert stack["StackStatus"] == "CREATE_COMPLETE", (
        f"stack ended {stack['StackStatus']!r}, expected CREATE_COMPLETE; prefix {prefix!r}: "
        f"{[e.get('ResourceStatusReason') for e in cfn.describe_stack_events(StackName=stack_id)['StackEvents'] if 'FAILED' in e['ResourceStatus']]!r}"
    )
    bucket = cfn.describe_stack_resource(StackName=stack_id, LogicalResourceId="Store")[
        "StackResourceDetail"]["PhysicalResourceId"]
    ctx.on_cleanup(lambda: _purge(s3, bucket))
    outputs = {o["OutputKey"]: o["OutputValue"] for o in stack.get("Outputs", [])}
    assert outputs.get("Name") == bucket, (
        f"Ref of the bucket must be its physical name; got {outputs.get('Name')!r} vs {bucket!r}"
    )
    # An account-regional name is the prefix, the owning account, the region and "-an".
    want = f"{prefix}-{ctx.account}-{ctx.region}-an"
    assert bucket == want, f"bucket name has {len(bucket)} chars, expected the {len(want)}-char form"
    head = s3.head_bucket(Bucket=bucket)["ResponseMetadata"]["HTTPStatusCode"]
    assert head == 200, f"HeadBucket on the prefixed bucket returned {head!r}, expected 200"

    s3.put_object(Bucket=bucket, Key="probe.txt", Body=b"prefixed")
    got = s3.get_object(Bucket=bucket, Key="probe.txt")["Body"].read()
    assert got == b"prefixed", f"object read back {got!r}, expected b'prefixed'"
    tag_set = s3.get_bucket_tagging(Bucket=bucket)["TagSet"]
    assert {"Key": "sim2real", "Value": CHECK} in tag_set, f"bucket tags were {tag_set!r}"

    drift = cfn.detect_stack_resource_drift(StackName=stack_id, LogicalResourceId="Store")[
        "StackResourceDrift"]
    expected = json.loads(drift["ExpectedProperties"])
    actual = json.loads(drift["ActualProperties"])
    assert drift["StackResourceDriftStatus"] == "IN_SYNC", (
        f"drift status {drift['StackResourceDriftStatus']!r}, differences "
        f"{drift.get('PropertyDifferences')!r}; expected {expected!r} actual {actual!r}"
    )
    assert "BucketNamePrefix" not in actual, (
        f"a write-only property must not be read back; actual properties {sorted(actual)!r}"
    )
    assert "BucketNamePrefix" not in expected, (
        f"drift must not expect a write-only property; expected properties {sorted(expected)!r}"
    )
    assert sorted(actual) == sorted(expected), (
        f"actual {sorted(actual)!r} and expected {sorted(expected)!r} properties differ"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
