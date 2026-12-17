"""update-stack-set-identical-operation-id-replay-runs-once."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-stack-set-identical-operation-id-replay-runs-once"
GROUP = "stack-sets"
SERVICES = ["cloudformation"]

_TEMPLATE = json.dumps({"Resources": {"Marker": {"Type": "AWS::CloudFormation::WaitConditionHandle"}}})
_OP_DONE = {"SUCCEEDED", "FAILED", "STOPPED"}


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _drop_role(iam, name: str) -> None:
    """Remove the inline policy, then the role itself."""
    _teardown(lambda: iam.delete_role_policy(RoleName=name, PolicyName="assume-exec"),
              "NoSuchEntity")()
    iam.delete_role(RoleName=name)


def _make_roles(ctx, iam):
    """An administration role CloudFormation assumes, and the execution role it may assume."""
    admin = ctx.unique_name("sim2real-behav-ssadm-")
    execute = ctx.unique_name("sim2real-behav-ssexe-")
    trust_cfn = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "cloudformation.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    trust_account = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"AWS": f"arn:aws:iam::{ctx.account}:root"},
        "Action": "sts:AssumeRole"}]}
    tag = [{"Key": "sim2real", "Value": CHECK}]
    ctx.on_cleanup(_teardown(lambda: _drop_role(iam, execute), "NoSuchEntity"))
    exec_arn = iam.create_role(RoleName=execute, AssumeRolePolicyDocument=json.dumps(trust_account),
                               Tags=tag)["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: _drop_role(iam, admin), "NoSuchEntity"))
    admin_arn = iam.create_role(RoleName=admin, AssumeRolePolicyDocument=json.dumps(trust_cfn),
                                Tags=tag)["Role"]["Arn"]
    iam.put_role_policy(RoleName=admin, PolicyName="assume-exec", PolicyDocument=json.dumps({
        "Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Action": "sts:AssumeRole", "Resource": exec_arn}]}))
    return admin_arn, execute


def _create_stack_set(cfn, name, admin_arn, exec_name):
    """CreateStackSet, retried a bounded number of times while the new role propagates in IAM."""
    for attempt in range(8):
        try:
            return cfn.create_stack_set(
                StackSetName=name, TemplateBody=_TEMPLATE, Description="initial",
                PermissionModel="SELF_MANAGED", AdministrationRoleARN=admin_arn,
                ExecutionRoleName=exec_name, Tags=[{"Key": "sim2real", "Value": name}])
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ValidationError" or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 15))
    raise AssertionError("unreachable")


def _settle(ctx, cfn, name, op_id):
    """Poll DescribeStackSetOperation until the operation is in a terminal status; return it."""
    left = ctx.time_left()
    deadline = time.monotonic() + (240.0 if left is None else min(240.0, left - 60))
    while True:
        op = cfn.describe_stack_set_operation(StackSetName=name, OperationId=op_id)["StackSetOperation"]
        if op["Status"] in _OP_DONE:
            return op
        if time.monotonic() > deadline:
            raise AssertionError(f"operation still {op['Status']!r} at the deadline")
        time.sleep(2)


def _operation_ids(cfn, name):
    pages = cfn.get_paginator("list_stack_set_operations").paginate(StackSetName=name)
    return sorted(s["OperationId"] for p in pages for s in p["Summaries"])


@tags("axis:happy-path", "cap:c1", "cap:c4", "concern:deploy", "plane:control")
def run(ctx) -> None:
    """Resubmitting an identical UpdateStackSet with the OperationId of a finished operation returns
    that OperationId and starts nothing: the stack set still lists that one operation, unchanged.
    """
    cfn = ctx.client("cloudformation")
    iam = ctx.client("iam")
    admin_arn, exec_name = _make_roles(ctx, iam)
    name = ctx.unique_name("sim2real-behav-ssidem-")
    _create_stack_set(cfn, name, admin_arn, exec_name)
    ctx.on_cleanup(_teardown(lambda: cfn.delete_stack_set(StackSetName=name),
                             "StackSetNotFoundException"))

    op_id = ctx.unique_name("op-")
    request = dict(StackSetName=name, TemplateBody=_TEMPLATE, Description="updated-once",
                   AdministrationRoleARN=admin_arn, ExecutionRoleName=exec_name, OperationId=op_id)
    first = cfn.update_stack_set(**request)
    assert first["OperationId"] == op_id, f"first call answered OperationId {first['OperationId']!r}"
    done = _settle(ctx, cfn, name, op_id)
    assert done["Status"] == "SUCCEEDED", f"the update operation ended {done['Status']!r}"

    replay = cfn.update_stack_set(**request)
    assert replay["OperationId"] == op_id, (
        f"identical replay answered OperationId {replay['OperationId']!r}, not the original one"
    )

    again = _settle(ctx, cfn, name, op_id)
    before = (done["Status"], done["CreationTimestamp"], done["EndTimestamp"])
    after = (again["Status"], again["CreationTimestamp"], again["EndTimestamp"])
    assert after == before, f"the replay changed the operation record: {before!r} -> {after!r}"
    ids = _operation_ids(cfn, name)
    assert ids == [op_id], f"the stack set lists operations {ids!r}; expected only the original one"
    described = cfn.describe_stack_set(StackSetName=name)["StackSet"]["Description"]
    assert described == "updated-once", f"stack set Description is {described!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
