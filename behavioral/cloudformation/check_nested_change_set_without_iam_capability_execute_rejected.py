"""nested-change-set-without-iam-capability-execute-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "nested-change-set-without-iam-capability-execute-rejected"
GROUP = "change-sets"
SERVICES = ["cloudformation"]

_TERMINAL_STACK = {
    "CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED",
    "UPDATE_COMPLETE", "UPDATE_ROLLBACK_COMPLETE", "UPDATE_ROLLBACK_FAILED",
    "DELETE_COMPLETE", "DELETE_FAILED",
}

_UUID = r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"

_CHILD = {
    "AWSTemplateFormatVersion": "2010-09-09",
    "Resources": {
        "WorkerRole": {
            "Type": "AWS::IAM::Role",
            "Properties": {
                "AssumeRolePolicyDocument": {
                    "Version": "2012-10-17",
                    "Statement": [{
                        "Effect": "Allow",
                        "Principal": {"Service": "lambda.amazonaws.com"},
                        "Action": "sts:AssumeRole",
                    }],
                },
                "Tags": [{"Key": "sim2real", "Value": "nested-capability"}],
            },
        }
    },
    "Outputs": {"RoleName": {"Value": {"Ref": "WorkerRole"}}},
}


def _refusal(fn):
    """(code, message) of the ClientError ``fn`` raises; a success raises AssertionError."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _settled_change_set(cfn, change_set_id, budget_s=240):
    """Poll a change set by id until CREATE_COMPLETE or FAILED; return the description."""
    deadline = time.monotonic() + budget_s
    while True:
        desc = cfn.describe_change_set(ChangeSetName=change_set_id)
        if desc["Status"] in ("CREATE_COMPLETE", "FAILED"):
            return desc
        if time.monotonic() > deadline:
            raise AssertionError(f"change set still {desc['Status']!r} after {budget_s}s")
        time.sleep(2)


def _settled_stack(cfn, stack, budget_s=420):
    deadline = time.monotonic() + budget_s
    while True:
        status = cfn.describe_stacks(StackName=stack)["Stacks"][0]["StackStatus"]
        if status in _TERMINAL_STACK:
            return status
        if time.monotonic() > deadline:
            raise AssertionError(f"stack still {status!r} after {budget_s}s")
        time.sleep(2)


def _assert_change_set_arn(ctx, change_set_id, name):
    """A change set id is its ARN in the caller's account and Region, ending in a UUID."""
    prefix = re.escape(f"arn:aws:cloudformation:{ctx.region}:{ctx.account}:changeSet/{name}/")
    assert re.fullmatch(prefix + _UUID, change_set_id), (
        f"change set {name} id does not have the changeSet/{name}/<uuid> ARN shape in this account and Region"
    )


def _resources(cfn, stack):
    pages = cfn.get_paginator("list_stack_resources").paginate(StackName=stack)
    return {r["LogicalResourceId"]: r for page in pages for r in page["StackResourceSummaries"]}


def _delete_stack(cfn, stack):
    """Delete the stack and wait until it is gone; DeleteStack of an absent stack succeeds."""
    cfn.delete_stack(StackName=stack)
    cfn.get_waiter("stack_delete_complete").wait(
        StackName=stack, WaiterConfig={"Delay": 2, "MaxAttempts": 240}
    )


def _delete_object(s3, bucket, key):
    try:
        s3.delete_object(Bucket=bucket, Key=key)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _delete_bucket(s3, bucket):
    try:
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A nested change set whose child creates an IAM role without CAPABILITY_IAM ends FAILED and
    UNAVAILABLE, and ExecuteChangeSet refuses it with InvalidChangeSetStatus; with it, it applies.
    """
    cfn = ctx.client("cloudformation")
    s3 = ctx.client("s3")
    iam = ctx.client("iam")

    bucket = ctx.unique_name("sim2real-behav-nestcap-")
    # us-east-1 is the one Region where CreateBucket refuses a LocationConstraint.
    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=bucket)
    else:
        s3.create_bucket(Bucket=bucket, CreateBucketConfiguration={"LocationConstraint": ctx.region})
    ctx.on_cleanup(lambda: _delete_bucket(s3, bucket))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    s3.put_object(Bucket=bucket, Key="child.json", Body=json.dumps(_CHILD).encode())
    ctx.on_cleanup(lambda: _delete_object(s3, bucket, "child.json"))
    child_url = f"https://{bucket}.s3.{ctx.region}.amazonaws.com/child.json"
    root = json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {"Child": {"Type": "AWS::CloudFormation::Stack", "Properties": {"TemplateURL": child_url}}},
    })
    stack_tags = [{"Key": "sim2real", "Value": CHECK}]

    # Positive control: the identical request acknowledging CAPABILITY_IAM applies the child's role.
    control = ctx.unique_name("sim2real-behav-nestok-")
    ctx.on_cleanup(lambda: _delete_stack(cfn, control))
    ok_id = cfn.create_change_set(
        StackName=control, ChangeSetName="withcap", ChangeSetType="CREATE", TemplateBody=root,
        IncludeNestedStacks=True, Capabilities=["CAPABILITY_IAM"], Tags=stack_tags,
    )["Id"]
    _assert_change_set_arn(ctx, ok_id, "withcap")
    ok = _settled_change_set(cfn, ok_id)
    assert (ok["Status"], ok["ExecutionStatus"]) == ("CREATE_COMPLETE", "AVAILABLE"), (
        f"change set with CAPABILITY_IAM settled as {(ok['Status'], ok['ExecutionStatus'])!r}"
    )
    cfn.execute_change_set(ChangeSetName=ok_id)
    assert _settled_stack(cfn, control) == "CREATE_COMPLETE", "control stack did not reach CREATE_COMPLETE"
    child_stack = _resources(cfn, control)["Child"]["PhysicalResourceId"]
    # A nested stack is named after its parent and logical id; its physical id is its stack ARN.
    child_shape = re.escape(f"arn:aws:cloudformation:{ctx.region}:{ctx.account}:stack/{control}-Child-")
    assert re.fullmatch(child_shape + r"[A-Za-z0-9]+/" + _UUID, child_stack), (
        "nested stack physical id is not a stack ARN named <parent>-Child-<suffix> in this account and Region"
    )
    role_name = _resources(cfn, child_stack)["WorkerRole"]["PhysicalResourceId"]
    assert re.fullmatch(r"[\w+=,.@-]{1,64}", role_name) and "-WorkerRole-" in role_name, (
        f"nested role physical id is not an IAM role name carrying its logical id ({len(role_name)} chars)"
    )
    role = iam.get_role(RoleName=role_name)["Role"]
    assert role["Arn"] == f"arn:aws:iam::{ctx.account}:role/{role_name}", (
        "nested role ARN is not role/<physical id> in this account"
    )
    trust = role["AssumeRolePolicyDocument"]
    principals = [s["Principal"]["Service"] for s in trust["Statement"]]
    assert principals == ["lambda.amazonaws.com"], f"nested role trust principals are {principals!r}"

    # The one change: CAPABILITY_IAM is not acknowledged.
    stack = ctx.unique_name("sim2real-behav-nestcap-")
    ctx.on_cleanup(lambda: _delete_stack(cfn, stack))
    bad_id = cfn.create_change_set(
        StackName=stack, ChangeSetName="nocap", ChangeSetType="CREATE", TemplateBody=root,
        IncludeNestedStacks=True, Tags=stack_tags,
    )["Id"]
    _assert_change_set_arn(ctx, bad_id, "nocap")
    bad = _settled_change_set(cfn, bad_id)
    assert (bad["Status"], bad["ExecutionStatus"]) == ("FAILED", "UNAVAILABLE"), (
        f"change set without CAPABILITY_IAM settled as {(bad['Status'], bad['ExecutionStatus'])!r}"
    )

    got = _refusal(lambda: cfn.execute_change_set(ChangeSetName=bad_id))
    expected = (
        "InvalidChangeSetStatus",
        f"ChangeSet [{bad_id}] cannot be executed in its current status of [FAILED]",
    )
    assert got == expected, f"executing the FAILED change set: expected {expected!r}, got {got!r}"

    # Effect absent: the refused stack provisioned nothing and its change set is unchanged.
    created = _resources(cfn, stack)
    assert created == {}, f"stack behind the refused change set holds resources {sorted(created)!r}"
    again = cfn.describe_change_set(ChangeSetName=bad_id)
    assert (again["Status"], again["ExecutionStatus"]) == ("FAILED", "UNAVAILABLE"), (
        f"refused change set is now {(again['Status'], again['ExecutionStatus'])!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
