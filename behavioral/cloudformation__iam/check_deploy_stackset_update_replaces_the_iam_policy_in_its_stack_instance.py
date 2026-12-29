"""deploy-stackset-update-replaces-the-iam-policy-in-its-stack-instance."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-stackset-update-replaces-the-iam-policy-in-its-stack-instance"
GROUP = "deploy"
SERVICES = ["cloudformation", "iam"]



def paginate(client, op, key, **kw):
    """Every item under ``key`` across all pages of ``op``; presence and absence read every page.

    A ``key`` the operation's output does not declare fails instead of reading as [].
    """
    model = client.meta.service_model.operation_model(client.meta.method_to_api_mapping[op])
    assert key in model.output_shape.members, f"{op} output has no member {key!r}"
    return [x for page in client.get_paginator(op).paginate(**kw) for x in page.get(key, [])]


def until_raises(fn, timeout_s=90.0):
    """Poll ``fn()`` every 2 s until it raises a ClientError (an eventually consistent delete).

    Grade the error afterwards with _refusal; a success past the deadline fails.
    """
    deadline = time.monotonic() + timeout_s
    while True:
        try:
            result = fn()
        except ClientError:
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"still answering after {timeout_s:.0f}s: {result!r}")
        time.sleep(2)


def _policy_name(iam, arn, timeout_s=90.0):
    """GetPolicy polled every 2 s while IAM answers NoSuchEntity; the policy's name once it reads.

    A policy a stack has just created can lag in IAM's reads; a deadline past that fails.
    """
    deadline = time.monotonic() + timeout_s
    while True:
        try:
            return iam.get_policy(PolicyArn=arn)["Policy"]["PolicyName"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NoSuchEntity" or time.monotonic() > deadline:
                raise
        time.sleep(2)


def _refusal(fn, undo=None):
    """``(code, message)`` of the ClientError ``fn()`` raises; an unexpected success fails.

    On an unexpected success ``undo(result)`` registers the cleanup before the failure is raised.
    """
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"].get("Code"), exc.response["Error"].get("Message")
    if undo is not None:
        undo(result)
    raise AssertionError(f"expected a refusal but the call succeeded: {result!r}")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises; only ``not_found`` means gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _role(ctx, iam, name, trust_principal, statements):
    """A role trusting ``trust_principal`` with one inline policy; its deletion is registered."""
    trust = json.dumps({"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": trust_principal, "Action": "sts:AssumeRole"}]})
    delay = 2.0
    for attempt in range(8):
        try:
            arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=trust,
                                  Tags=[{"Key": "sim2real", "Value": name}])["Role"]["Arn"]
            break
        except ClientError as exc:
            # A role named as a principal moments after its own create is refused until visible.
            if exc.response["Error"]["Code"] != "MalformedPolicyDocument" or attempt == 7:
                raise
        time.sleep(delay)
        delay = min(delay * 1.5, 10.0)
    ctx.on_cleanup(_teardown(lambda n=name: iam.delete_role(RoleName=n), "NoSuchEntity"))
    iam.put_role_policy(RoleName=name, PolicyName="inline", PolicyDocument=json.dumps(
        {"Version": "2012-10-17", "Statement": statements}))
    ctx.on_cleanup(_teardown(
        lambda n=name: iam.delete_role_policy(RoleName=n, PolicyName="inline"), "NoSuchEntity"))
    return arn


def _stack_set_roles(ctx, iam, partition, policy_prefix):
    """Self-managed administration and execution roles in this account; ``(admin ARN, exec name)``.

    The execution role may manage only managed policies whose names start with ``policy_prefix``.
    """
    admin_name = ctx.unique_name("sim2real-ssadm-")
    exec_name = ctx.unique_name("sim2real-ssexe-")
    admin_arn = _role(ctx, iam, admin_name, {"Service": "cloudformation.amazonaws.com"}, [{
        "Effect": "Allow", "Action": "sts:AssumeRole",
        "Resource": f"arn:{partition}:iam::{ctx.account}:role/{exec_name}",
    }])
    _role(ctx, iam, exec_name, {"AWS": admin_arn}, [
        {"Effect": "Allow", "Action": "cloudformation:*", "Resource": "*"},
        {"Effect": "Allow",
         "Action": ["iam:CreatePolicy", "iam:DeletePolicy", "iam:GetPolicy",
                    "iam:GetPolicyVersion", "iam:ListPolicyVersions", "iam:CreatePolicyVersion",
                    "iam:DeletePolicyVersion", "iam:ListEntitiesForPolicy",
                    "iam:TagPolicy", "iam:UntagPolicy"],
         "Resource": f"arn:{partition}:iam::{ctx.account}:policy/{policy_prefix}*"},
    ])
    return admin_arn, exec_name


def _wait_operation(cf, set_name, op_id, timeout_s=600.0):
    """DescribeStackSetOperation polled until the operation is terminal; return the operation."""
    deadline = time.monotonic() + timeout_s
    while True:
        op = cf.describe_stack_set_operation(StackSetName=set_name, OperationId=op_id)[
            "StackSetOperation"]
        if op["Status"] in ("SUCCEEDED", "FAILED", "STOPPED"):
            return op
        if time.monotonic() > deadline:
            raise AssertionError(f"operation {op_id} still {op['Status']!r} after {timeout_s:.0f}s")
        time.sleep(2)


def _instances(cf, set_name):
    return paginate(cf, "list_stack_instances", "Summaries", StackSetName=set_name)


def _deploy_instance(cf, set_name, account, region, timeout_s):
    """CreateStackInstances in this account and Region; return the terminal operation.

    Fresh roles may not yet be trusted when the first operation runs; only that refusal, read in
    the instance's status reason, is retried, at most three times.
    """
    for attempt in range(3):
        op_id = cf.create_stack_instances(
            StackSetName=set_name, Accounts=[account], Regions=[region],
            OperationPreferences={"FailureToleranceCount": 0, "MaxConcurrentCount": 1},
        )["OperationId"]
        op = _wait_operation(cf, set_name, op_id, timeout_s)
        reasons = [i.get("StatusReason") or "" for i in _instances(cf, set_name)]
        untrusted = any("role with trust relationship" in r for r in reasons)
        if op["Status"] == "SUCCEEDED" or not untrusted or attempt == 2:
            return op
        _wait_operation(cf, set_name, cf.delete_stack_instances(
            StackSetName=set_name, Accounts=[account], Regions=[region], RetainStacks=False,
        )["OperationId"], timeout_s)
        # IAM exposes no condition that says a new trust policy is in effect; the retry is it.
        time.sleep(2)
    raise AssertionError("unreachable")


def _remove_stack_set(cf, set_name, timeout_s=600.0):
    """Wait out running operations, delete every instance with its stack, then the stack set."""
    try:
        ops = paginate(cf, "list_stack_set_operations", "Summaries", StackSetName=set_name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "StackSetNotFoundException":
            return
        raise
    for op in ops:
        if op["Status"] not in ("SUCCEEDED", "FAILED", "STOPPED"):
            _wait_operation(cf, set_name, op["OperationId"], timeout_s)
    present = _instances(cf, set_name)
    if present:
        op = _wait_operation(cf, set_name, cf.delete_stack_instances(
            StackSetName=set_name,
            Accounts=sorted({i["Account"] for i in present}),
            Regions=sorted({i["Region"] for i in present}),
            RetainStacks=False,
        )["OperationId"], timeout_s)
        if op["Status"] != "SUCCEEDED":
            raise AssertionError(f"DeleteStackInstances on {set_name} ended {op['Status']!r}")
    cf.delete_stack_set(StackSetName=set_name)


_TEMPLATE = json.dumps({
    "AWSTemplateFormatVersion": "2010-09-09",
    "Parameters": {"PolicyName": {"Type": "String"}},
    "Resources": {"Policy": {"Type": "AWS::IAM::ManagedPolicy", "Properties": {
        "ManagedPolicyName": {"Ref": "PolicyName"},
        "PolicyDocument": {"Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Action": "iam:GetUser",
            "Resource": {"Fn::Sub": "arn:${AWS::Partition}:iam::${AWS::AccountId}:user/${PolicyName}"},
        }]},
    }}},
    "Outputs": {"PolicyArn": {"Value": {"Ref": "Policy"}}},
})


def _outputs(cf, stack_id):
    stack = cf.describe_stacks(StackName=stack_id)["Stacks"][0]
    return stack["StackStatus"], {o["OutputKey"]: o["OutputValue"] for o in stack.get("Outputs", [])}


@tags("axis:happy-path", "cap:c3", "cap:c4", "concern:deploy", "plane:control")
def run(ctx) -> None:
    """An UpdateStackSet naming no accounts or Regions updates the stack instance it has: a new
    policy name replaces the instance's IAM managed policy, so IAM serves the new policy, the old
    one is gone, and the instance's own stack outputs the new ARN.

    Reference: https://docs.aws.amazon.com/AWSCloudFormation/latest/UserGuide/stacksets-update.html
    Reference: https://docs.aws.amazon.com/AWSCloudFormation/latest/APIReference/API_UpdateStackSet.html
    """
    cf = ctx.client("cloudformation")
    iam = ctx.client("iam")
    partition = ctx.client("sts").get_caller_identity()["Arn"].split(":")[1]
    prefix = ctx.unique_name("sim2real-ssupd-")
    first, second = f"{prefix}-a", f"{prefix}-b"
    first_arn = f"arn:{partition}:iam::{ctx.account}:policy/{first}"
    second_arn = f"arn:{partition}:iam::{ctx.account}:policy/{second}"
    admin_arn, exec_name = _stack_set_roles(ctx, iam, partition, prefix)
    # fixed-wait: IAM exposes no condition that says a new trust policy is in effect.
    time.sleep(10)

    set_name = ctx.unique_name("sim2real-ssupd-set-")
    ctx.on_cleanup(lambda: _remove_stack_set(cf, set_name))
    cf.create_stack_set(
        StackSetName=set_name, TemplateBody=_TEMPLATE,
        Parameters=[{"ParameterKey": "PolicyName", "ParameterValue": first}],
        Capabilities=["CAPABILITY_NAMED_IAM"], PermissionModel="SELF_MANAGED",
        AdministrationRoleARN=admin_arn, ExecutionRoleName=exec_name,
        Tags=[{"Key": "sim2real", "Value": set_name}],
    )
    op = _deploy_instance(cf, set_name, ctx.account, ctx.region, 600.0)
    assert op["Status"] == "SUCCEEDED", f"CreateStackInstances ended {op['Status']!r}"
    instances = _instances(cf, set_name)
    assert [(i["Account"], i["Region"]) for i in instances] == [(ctx.account, ctx.region)], (
        f"stack instances {instances!r}")
    stack_id = instances[0]["StackId"]
    status, out = _outputs(cf, stack_id)
    assert (status, out.get("PolicyArn")) == ("CREATE_COMPLETE", first_arn), (
        f"instance stack before the update: {(status, out)!r}, expected the policy {first_arn!r}")
    name = _policy_name(iam, first_arn)
    assert name == first, f"IAM names the deployed policy {name!r}, expected {first!r}"

    op_id = cf.update_stack_set(
        StackSetName=set_name, UsePreviousTemplate=True,
        Parameters=[{"ParameterKey": "PolicyName", "ParameterValue": second}],
        Capabilities=["CAPABILITY_NAMED_IAM"],
        AdministrationRoleARN=admin_arn, ExecutionRoleName=exec_name,
        OperationPreferences={"FailureToleranceCount": 0, "MaxConcurrentCount": 1},
    )["OperationId"]
    op = _wait_operation(cf, set_name, op_id)
    assert (op["Action"], op["Status"]) == ("UPDATE", "SUCCEEDED"), (
        f"UpdateStackSet operation ended {(op['Action'], op['Status'])!r}")

    # The same instance stack was updated in place; its policy was replaced through IAM.
    instances = _instances(cf, set_name)
    got = [(i["StackId"], i["Status"]) for i in instances]
    assert got == [(stack_id, "CURRENT")], f"instances after the update {got!r}"
    status, out = _outputs(cf, stack_id)
    assert (status, out.get("PolicyArn")) == ("UPDATE_COMPLETE", second_arn), (
        f"instance stack after the update: {(status, out)!r}, expected the policy {second_arn!r}")
    name = _policy_name(iam, second_arn)
    assert name == second, f"IAM names the replacement policy {name!r}, expected {second!r}"
    until_raises(lambda: iam.get_policy(PolicyArn=first_arn))
    got = _refusal(lambda: iam.get_policy(PolicyArn=first_arn))
    want = ("NoSuchEntity", f"Policy {first_arn} was not found.")
    assert got == want, f"expected {want!r}, got {got!r}"

    _remove_stack_set(cf, set_name)
    until_raises(lambda: iam.get_policy(PolicyArn=second_arn))
    got = _refusal(lambda: iam.get_policy(PolicyArn=second_arn))
    want = ("NoSuchEntity", f"Policy {second_arn} was not found.")
    assert got == want, f"expected {want!r}, got {got!r}"
    got = _refusal(lambda: cf.describe_stack_set(StackSetName=set_name))
    want = ("StackSetNotFoundException", f"StackSet {set_name} not found")
    assert got == want, f"expected {want!r}, got {got!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
