"""change-set-removing-a-non-empty-bucket-warns-and-stays-available."""
from __future__ import annotations

import json
import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "change-set-removing-a-non-empty-bucket-warns-and-stays-available"
GROUP = "pre-deployment-validation"
SERVICES = ["cloudformation"]

_TAG = {"Key": "sim2real", "Value": CHECK}
_WITH_BUCKET = json.dumps({"Resources": {
    "Keep": {"Type": "AWS::CloudFormation::WaitConditionHandle"},
    "Store": {"Type": "AWS::S3::Bucket", "Properties": {"Tags": [_TAG]}},
}})
_WITHOUT_BUCKET = json.dumps({"Resources": {
    "Keep": {"Type": "AWS::CloudFormation::WaitConditionHandle"},
}})
_UUID = r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"


def _cfn_arn(ctx, kind: str, name: str) -> str:
    """Pattern of a CloudFormation ARN of ``kind`` for ``name`` in this run's Region and account."""
    return rf"arn:[^:]+:cloudformation:{re.escape(ctx.region)}:{ctx.account}:{kind}/{re.escape(name)}/{_UUID}"


def _delete_stack(cf, stack_id: str) -> None:
    cf.delete_stack(StackName=stack_id)
    cf.get_waiter("stack_delete_complete").wait(
        StackName=stack_id, WaiterConfig={"Delay": 2, "MaxAttempts": 150})


def _clear_bucket(s3, bucket: str) -> None:
    """Remove every object so the stack's delete can remove the bucket."""
    try:
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
            for obj in page.get("Contents", []):
                s3.delete_object(Bucket=bucket, Key=obj["Key"])
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _plan(ctx, cf, stack_id: str) -> tuple:
    """Create an UPDATE change set dropping the bucket; (terminal change set, its events)."""
    cs_name = ctx.unique_name("sim2real-csempty-")
    made = cf.create_change_set(StackName=stack_id, ChangeSetType="UPDATE",
                                ChangeSetName=cs_name, TemplateBody=_WITHOUT_BUCKET)
    assert re.fullmatch(_cfn_arn(ctx, "changeSet", cs_name), made["Id"] or ""), (
        "CreateChangeSet's Id is not a change set ARN naming the change set in this Region and account")
    assert made["StackId"] == stack_id, "CreateChangeSet answered for a different stack"
    left = ctx.time_left()
    left = 600.0 if left is None else left
    end = time.monotonic() + max(10.0, min(180.0, left - 60.0))
    while True:
        cs = cf.describe_change_set(ChangeSetName=made["Id"])
        if cs["Status"] in ("CREATE_COMPLETE", "FAILED", "DELETE_COMPLETE", "DELETE_FAILED"):
            assert cs["StackId"] == stack_id, "DescribeChangeSet names a different stack"
            break
        if time.monotonic() > end:
            raise AssertionError(f"change set still {cs['Status']!r} at the deadline")
        time.sleep(2)
    events = []
    for page in cf.get_paginator("describe_events").paginate(ChangeSetName=made["Id"]):
        events.extend(page["OperationEvents"])
    return cs, events


def _findings(events: list) -> list:
    return [(e.get("LogicalResourceId"), e.get("ResourceType"), e.get("ValidationName"),
             e.get("ValidationStatus"), e.get("ValidationFailureMode"), e.get("ValidationPath"))
            for e in events if e.get("EventType") == "VALIDATION_ERROR"]


@tags("axis:happy-path", "cap:c3", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A change set that removes a bucket holding objects stays AVAILABLE with a WARN-mode bucket
    emptiness finding on the bucket's resource; the same plan against the empty bucket raises none.

    Reference: https://docs.aws.amazon.com/AWSCloudFormation/latest/UserGuide/validate-stack-deployments.html
    """
    cf = ctx.client("cloudformation")
    s3 = ctx.client("s3")
    stack_name = ctx.unique_name("sim2real-csempty-")
    stack_id = cf.create_stack(StackName=stack_name, TemplateBody=_WITH_BUCKET, Tags=[_TAG])["StackId"]
    ctx.on_cleanup(lambda sid=stack_id: _delete_stack(cf, sid))
    assert re.fullmatch(_cfn_arn(ctx, "stack", stack_name), stack_id or ""), (
        "CreateStack's StackId is not a stack ARN naming the stack in this Region and account")
    cf.get_waiter("stack_create_complete").wait(
        StackName=stack_id, WaiterConfig={"Delay": 2, "MaxAttempts": 150})
    bucket = cf.describe_stack_resource(StackName=stack_id, LogicalResourceId="Store")[
        "StackResourceDetail"]["PhysicalResourceId"]
    ctx.on_cleanup(lambda b=bucket: _clear_bucket(s3, b))
    assert re.fullmatch(r"[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]", bucket or ""), (
        f"the bucket's physical id is not a bucket name: {len(bucket or '')} character(s)")
    assert re.fullmatch(rf"{re.escape(stack_name.lower())}-store-[a-z0-9]+", bucket), (
        f"the generated bucket name {bucket!r} is not the stack name, logical id and a suffix")

    # Control: removing the empty bucket plans cleanly.
    empty_cs, empty_events = _plan(ctx, cf, stack_id)
    assert (empty_cs["Status"], empty_cs["ExecutionStatus"]) == ("CREATE_COMPLETE", "AVAILABLE"), (
        f"plan against the empty bucket: {(empty_cs['Status'], empty_cs['ExecutionStatus'])!r}")
    actions = [(c["ResourceChange"]["LogicalResourceId"], c["ResourceChange"]["Action"])
               for c in empty_cs["Changes"]]
    assert actions == [("Store", "Remove")], f"the plan's changes: {actions!r}"
    assert _findings(empty_events) == [], f"an empty bucket drew findings {_findings(empty_events)!r}"

    key = f"{uuid.uuid4().hex}.txt"
    s3.put_object(Bucket=bucket, Key=key, Body=b"kept")
    full_cs, full_events = _plan(ctx, cf, stack_id)
    assert (full_cs["Status"], full_cs["ExecutionStatus"]) == ("CREATE_COMPLETE", "AVAILABLE"), (
        f"a WARN finding must not fail the change set: {(full_cs['Status'], full_cs['ExecutionStatus'])!r}")
    found = _findings(full_events)
    want = [("Store", "AWS::S3::Bucket", "BUCKET_EMPTINESS_VALIDATION", "FAILED", "WARN", "/Resources/Store")]
    assert found == want, f"validation findings for the non-empty bucket: expected {want!r}, got {found!r}"
    stack_ops = {e.get("OperationType") for e in full_events}
    assert stack_ops == {"CREATE_CHANGESET"}, f"operation types in the change set's events: {stack_ops!r}"

    # Planning executed nothing: the stack and the object are as they were.
    status = cf.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
    assert status == "CREATE_COMPLETE", f"the stack moved to {status!r} without an execution"
    assert s3.get_object(Bucket=bucket, Key=key)["Body"].read() == b"kept", "the object changed"

    # Restore: with the object gone the identical plan draws no finding again.
    s3.delete_object(Bucket=bucket, Key=key)
    again_cs, again_events = _plan(ctx, cf, stack_id)
    assert again_cs["Status"] == "CREATE_COMPLETE", f"plan after emptying: {again_cs['Status']!r}"
    assert _findings(again_events) == [], f"an emptied bucket still drew {_findings(again_events)!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
