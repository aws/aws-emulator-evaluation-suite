"""update-stack-instances-reused-operation-id-with-new-override-rejected."""
from __future__ import annotations

import json
import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-stack-instances-reused-operation-id-with-new-override-rejected"
GROUP = "stack-sets"
SERVICES = ["cloudformation"]

_TEMPLATE = json.dumps({
    "AWSTemplateFormatVersion": "2010-09-09",
    "Parameters": {"Shade": {"Type": "String", "Default": "amber"}},
    "Resources": {"Pin": {"Type": "AWS::CloudFormation::WaitConditionHandle"}},
    "Outputs": {"Shade": {"Value": {"Ref": "Shade"}}},
})
_TERMINAL = {"SUCCEEDED", "FAILED", "STOPPED"}
_STACK_ID = re.compile(r"^arn:aws[a-z-]*:cloudformation:[a-z0-9-]+:\d{12}:stack/StackSet-[\w-]+/[0-9a-f-]{36}$")


def _error(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the named not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _settle(ctx, cfn, stack_set, op_id) -> str:
    """Poll one stack set operation until it reaches a terminal status; return that status."""
    deadline = time.monotonic() + max(60.0, ctx.time_left() - 90.0)
    while True:
        status = cfn.describe_stack_set_operation(
            StackSetName=stack_set, OperationId=op_id
        )["StackSetOperation"]["Status"]
        if status in _TERMINAL:
            return status
        if time.monotonic() > deadline:
            raise AssertionError(f"operation {op_id!r} still {status!r} at its deadline")
        time.sleep(2)


def _roles(ctx, iam) -> tuple[str, str]:
    """An administration role CloudFormation assumes and an execution role it may assume."""
    tag = [{"Key": "sim2real", "Value": CHECK}]
    admin = ctx.unique_name("sim2real-behav-ssadm-")[:64]
    worker = ctx.unique_name("sim2real-behav-ssexe-")[:64]
    trust_cfn = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "cloudformation.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    admin_arn = iam.create_role(
        RoleName=admin, AssumeRolePolicyDocument=json.dumps(trust_cfn), Tags=tag
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=admin), "NoSuchEntity"))
    trust_acct = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"AWS": f"arn:aws:iam::{ctx.account}:root"},
        "Action": "sts:AssumeRole"}]}
    worker_arn = iam.create_role(
        RoleName=worker, AssumeRolePolicyDocument=json.dumps(trust_acct), Tags=tag
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=worker), "NoSuchEntity"))
    iam.put_role_policy(RoleName=worker, PolicyName="stacks", PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "cloudformation:*", "Resource": "*"}]}))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=worker, PolicyName="stacks"), "NoSuchEntity"))
    iam.put_role_policy(RoleName=admin, PolicyName="assume", PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "sts:AssumeRole", "Resource": worker_arn}]}))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=admin, PolicyName="assume"), "NoSuchEntity"))
    # fixed-wait: IAM exposes no read that reports a new role usable by another service.
    time.sleep(12)
    return admin_arn, worker


def _shade(cfn, stack_set, account, region) -> tuple[str, str]:
    """The instance's stack id and the Shade output its stack reports."""
    inst = cfn.describe_stack_instance(
        StackSetName=stack_set, StackInstanceAccount=account, StackInstanceRegion=region
    )["StackInstance"]
    stack = cfn.describe_stacks(StackName=inst["StackId"])["Stacks"][0]
    outs = {o["OutputKey"]: o["OutputValue"] for o in stack.get("Outputs", [])}
    return inst["StackId"], outs.get("Shade", "")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """An OperationId already used by a finished UpdateStackInstances is refused when sent again
    with a different override, the instance keeps the first value, and a fresh id applies it.
    """
    cfn = ctx.client("cloudformation")
    iam = ctx.client("iam")
    admin_arn, worker = _roles(ctx, iam)

    stack_set = ctx.unique_name("sim2real-behav-ssreuse-")
    cfn.create_stack_set(
        StackSetName=stack_set, TemplateBody=_TEMPLATE, PermissionModel="SELF_MANAGED",
        AdministrationRoleARN=admin_arn, ExecutionRoleName=worker,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_teardown(
        lambda: cfn.delete_stack_set(StackSetName=stack_set), "StackSetNotFoundException"))

    create_op = f"create-{uuid.uuid4()}"
    got = cfn.create_stack_instances(
        StackSetName=stack_set, Accounts=[ctx.account], Regions=[ctx.region], OperationId=create_op
    )["OperationId"]
    assert got == create_op, f"CreateStackInstances returned OperationId {got!r}, sent {create_op!r}"

    def _remove_instance() -> None:
        _settle(ctx, cfn, stack_set, create_op)
        op = cfn.delete_stack_instances(
            StackSetName=stack_set, Accounts=[ctx.account], Regions=[ctx.region],
            RetainStacks=False, OperationId=f"delete-{uuid.uuid4()}",
        )["OperationId"]
        end = _settle(ctx, cfn, stack_set, op)
        if end != "SUCCEEDED":
            raise AssertionError(f"deleting the stack instance ended {end!r}")

    ctx.on_cleanup(_remove_instance)
    end = _settle(ctx, cfn, stack_set, create_op)
    assert end == "SUCCEEDED", f"creating the stack instance ended {end!r}, expected SUCCEEDED"
    stack_id, _ = _shade(cfn, stack_set, ctx.account, ctx.region)
    assert _STACK_ID.match(stack_id), f"the instance's StackId {stack_id!r} is not a stack ARN"

    def _update(op_id: str, shade: str) -> str:
        return cfn.update_stack_instances(
            StackSetName=stack_set, Accounts=[ctx.account], Regions=[ctx.region],
            ParameterOverrides=[{"ParameterKey": "Shade", "ParameterValue": shade}],
            OperationId=op_id,
        )["OperationId"]

    used = f"update-{uuid.uuid4()}"
    assert _update(used, "teal") == used, "the first UpdateStackInstances did not echo its id"
    end = _settle(ctx, cfn, stack_set, used)
    assert end == "SUCCEEDED", f"the first update ended {end!r}, expected SUCCEEDED"
    _, shade = _shade(cfn, stack_set, ctx.account, ctx.region)
    assert shade == "teal", f"after the first update the Shade output was {shade!r}, expected 'teal'"

    code, message = _error(lambda: _update(used, "coral"))
    # The message names the reused id; grade its template with that id masked.
    got = (code, message.replace(used, "<operation-id>"))
    assert got == ("OperationIdAlreadyExistsException", "Operation with Id <operation-id> already exists"), (
        f"reusing a finished operation's id with a new override answered {got!r}"
    )

    ops = [
        s for page in cfn.get_paginator("list_stack_set_operations").paginate(StackSetName=stack_set)
        for s in page["Summaries"]
    ]
    assert sorted(s["Action"] for s in ops) == ["CREATE", "UPDATE"], (
        f"the refused call left operations {[(s['Action'], s['Status']) for s in ops]!r}"
    )
    inst = cfn.describe_stack_instance(
        StackSetName=stack_set, StackInstanceAccount=ctx.account, StackInstanceRegion=ctx.region
    )["StackInstance"]
    overrides = {p["ParameterKey"]: p["ParameterValue"] for p in inst.get("ParameterOverrides", [])}
    assert overrides == {"Shade": "teal"}, f"the instance's overrides became {overrides!r}"
    _, shade = _shade(cfn, stack_set, ctx.account, ctx.region)
    assert shade == "teal", f"the refused call changed the Shade output to {shade!r}"

    fresh = f"update-{uuid.uuid4()}"
    assert _update(fresh, "coral") == fresh, "the update with a fresh id did not echo its id"
    end = _settle(ctx, cfn, stack_set, fresh)
    assert end == "SUCCEEDED", f"the update with a fresh id ended {end!r}, expected SUCCEEDED"
    _, shade = _shade(cfn, stack_set, ctx.account, ctx.region)
    assert shade == "coral", f"after the fresh-id update the Shade output was {shade!r}, expected 'coral'"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
