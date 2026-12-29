"""deploy-stackset-update-custom-execution-role-carries-later-updates."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-stackset-update-custom-execution-role-carries-later-updates"
GROUP = "deploy"
SERVICES = ["cloudformation", "iam"]

_DONE = ("SUCCEEDED", "FAILED", "STOPPED")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises; only not-found means gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _deadline(ctx, cap_s):
    left = ctx.time_left()
    budget = cap_s if left is None else max(5.0, min(cap_s, left - 60.0))
    return time.monotonic() + budget


def _make_role(ctx, iam, name, principal, condition, actions_by_resource):
    """Create role ``name`` trusting ``principal`` with one inline policy; register both deletes."""
    trust = {"Effect": "Allow", "Principal": principal, "Action": "sts:AssumeRole"}
    if condition:
        trust["Condition"] = condition
    arn = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [trust]}),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda n=name: iam.delete_role(RoleName=n), "NoSuchEntity"))
    statements = [{"Effect": "Allow", "Action": acts, "Resource": res}
                  for res, acts in actions_by_resource]
    iam.put_role_policy(RoleName=name, PolicyName="inline-grant", PolicyDocument=json.dumps(
        {"Version": "2012-10-17", "Statement": statements}))
    ctx.on_cleanup(_teardown(
        lambda n=name: iam.delete_role_policy(RoleName=n, PolicyName="inline-grant"),
        "NoSuchEntity"))
    return arn


def _operation(ctx, cf, stack_set, op_id):
    """The stack set operation once it reaches a terminal status."""
    until = _deadline(ctx, 600.0)
    while True:
        op = cf.describe_stack_set_operation(StackSetName=stack_set, OperationId=op_id)
        op = op["StackSetOperation"]
        if op["Status"] in _DONE:
            return op
        if time.monotonic() > until:
            raise AssertionError(f"operation {op['Action']} still {op['Status']!r}")
        time.sleep(2)


def _template(policy_name, policy_arn_marker, group_name=None, attach=False):
    resources = {"Policy": {"Type": "AWS::IAM::ManagedPolicy", "Properties": {
        "ManagedPolicyName": policy_name,
        "PolicyDocument": {"Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Action": "sqs:GetQueueUrl", "Resource": policy_arn_marker}]},
    }}}
    if group_name:
        props = {"GroupName": group_name}
        if attach:
            props["ManagedPolicyArns"] = [{"Ref": "Policy"}]
        resources["Team"] = {"Type": "AWS::IAM::Group", "Properties": props}
    return json.dumps({"AWSTemplateFormatVersion": "2010-09-09", "Resources": resources})


def _remove_instance(ctx, cf, stack_set, account, region):
    """Delete the stack set's instance in ``account``/``region`` and wait; already gone is done."""
    try:
        rows = cf.list_stack_instances(StackSetName=stack_set)["Summaries"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "StackSetNotFoundException":
            return
        raise
    if not rows:
        return
    op_id = cf.delete_stack_instances(StackSetName=stack_set, Accounts=[account],
                                      Regions=[region], RetainStacks=False)["OperationId"]
    op = _operation(ctx, cf, stack_set, op_id)
    if op["Status"] != "SUCCEEDED":
        raise AssertionError(f"removing the stack instance ended {op['Status']!r}")


def _reasons(cf, stack_set, op_id):
    """The per-instance status reasons of an operation, quoted in a failure message."""
    return [r.get("StatusReason")
            for page in cf.get_paginator("list_stack_set_operation_results").paginate(
                StackSetName=stack_set, OperationId=op_id)
            for r in page["Summaries"]]


def _first_instance(ctx, cf, stack_set, attempts=4):
    """CreateStackInstances in this account and Region, repeated while the new roles propagate."""
    for attempt in range(attempts):
        op_id = cf.create_stack_instances(
            StackSetName=stack_set, Accounts=[ctx.account], Regions=[ctx.region],
            OperationPreferences={"FailureToleranceCount": 0, "MaxConcurrentCount": 1},
        )["OperationId"]
        op = _operation(ctx, cf, stack_set, op_id)
        if op["Status"] == "SUCCEEDED" or attempt == attempts - 1:
            return op
        time.sleep(5 * 2 ** attempt)
    raise AssertionError("no attempt was made")


def _settled(ctx, read, want):
    """``read()`` once it equals ``want``, polled while IAM converges; the last value raises."""
    until = _deadline(ctx, 90.0)
    while True:
        try:
            got = read()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NoSuchEntity":
                raise
            got = exc.response["Error"]["Code"]
        if got == want:
            return got
        if time.monotonic() > until:
            raise AssertionError(f"read {got!r}, expected {want!r}")
        time.sleep(2)


def _group_policy_arns(iam, group):
    return sorted(p["PolicyArn"]
                  for page in iam.get_paginator("list_attached_group_policies").paginate(
                      GroupName=group)
                  for p in page["AttachedPolicies"])


def _not_found(ctx, fn):
    """(code, message) once ``fn`` is refused, polled while a delete settles; never refused raises."""
    until = _deadline(ctx, 90.0)
    while True:
        try:
            got = fn()
        except ClientError as exc:
            return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
        if time.monotonic() > until:
            raise AssertionError(f"still answering after the delete: {got!r}")
        time.sleep(2)


@tags("axis:happy-path", "cap:c3", "concern:deploy", "concern:representation", "plane:control")
def run(ctx) -> None:
    """An UpdateStackSet naming a custom execution role runs under that role, and a later update
    naming none keeps using it, so stack resources only that role may manage are deployed.

    Reference: https://docs.aws.amazon.com/AWSCloudFormation/latest/APIReference/API_UpdateStackSet.html
    Reference: https://docs.aws.amazon.com/AWSCloudFormation/latest/UserGuide/stacksets-prereqs-self-managed.html
    """
    cf = ctx.client("cloudformation")
    iam = ctx.client("iam")
    partition = ctx.client("sts").get_caller_identity()["Arn"].split(":")[1]
    iam_arn = f"arn:{partition}:iam::{ctx.account}"

    admin_name = ctx.unique_name("sim2real-xsvc-ssadmin-")
    narrow_name = ctx.unique_name("sim2real-xsvc-ssnarrow-")
    wide_name = ctx.unique_name("sim2real-xsvc-sswide-")
    stack_set = ctx.unique_name("sim2real-xsvc-ssrole-")
    policy_name = ctx.unique_name("sim2real-xsvc-sspolicy-")
    group_name = ctx.unique_name("sim2real-xsvc-ssgroup-")
    policy_arn = f"{iam_arn}:policy/{policy_name}"
    group_arn = f"{iam_arn}:group/{group_name}"
    marker = f"arn:{partition}:sqs:{ctx.region}:{ctx.account}:{policy_name}"

    policy_actions = ["iam:CreatePolicy", "iam:DeletePolicy", "iam:GetPolicy",
                      "iam:GetPolicyVersion", "iam:ListPolicyVersions", "iam:CreatePolicyVersion",
                      "iam:DeletePolicyVersion", "iam:ListEntitiesForPolicy", "iam:TagPolicy",
                      "iam:UntagPolicy", "iam:ListPolicyTags"]
    group_actions = ["iam:CreateGroup", "iam:DeleteGroup", "iam:GetGroup",
                     "iam:AttachGroupPolicy", "iam:DetachGroupPolicy",
                     "iam:ListAttachedGroupPolicies", "iam:ListGroupPolicies"]

    admin_arn = _make_role(ctx, iam, admin_name,
                           {"Service": "cloudformation.amazonaws.com"}, None,
                           [([f"{iam_arn}:role/{narrow_name}", f"{iam_arn}:role/{wide_name}"],
                             "sts:AssumeRole")])
    assert re.fullmatch(rf"{re.escape(iam_arn)}:role/{re.escape(admin_name)}", admin_arn), (
        f"CreateRole answered an ARN of length {len(admin_arn)} not in the role ARN form"
    )
    only_admin = {"ArnEquals": {"aws:PrincipalArn": admin_arn}}
    root = {"AWS": f"{iam_arn}:root"}
    # The narrow role manages the policy only; the wide one manages the policy and the group.
    _make_role(ctx, iam, narrow_name, root, only_admin,
               [("*", "cloudformation:*"), (policy_arn, policy_actions)])
    _make_role(ctx, iam, wide_name, root, only_admin,
               [("*", "cloudformation:*"), (policy_arn, policy_actions),
                (group_arn, group_actions),
                # The group handler's update reads its target as an ARN with an empty name.
                (f"{iam_arn}:group/*", "iam:UpdateGroup")])

    cf.create_stack_set(
        StackSetName=stack_set, TemplateBody=_template(policy_name, marker),
        Capabilities=["CAPABILITY_NAMED_IAM"], PermissionModel="SELF_MANAGED",
        AdministrationRoleARN=admin_arn, ExecutionRoleName=narrow_name,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_teardown(lambda: cf.delete_stack_set(StackSetName=stack_set),
                             "StackSetNotFoundException"))
    ctx.on_cleanup(lambda: _remove_instance(ctx, cf, stack_set, ctx.account, ctx.region))

    created = _first_instance(ctx, cf, stack_set)
    assert created["Status"] == "SUCCEEDED", f"the first instance ended {created['Status']!r}"
    assert created["ExecutionRoleName"] == narrow_name, (
        f"the create operation ran with an execution role name of length "
        f"{len(created['ExecutionRoleName'])}, not the stack set's first role"
    )
    _settled(ctx, lambda: iam.get_policy(PolicyArn=policy_arn)["Policy"]["Arn"], policy_arn)

    op_id = cf.update_stack_set(
        StackSetName=stack_set, TemplateBody=_template(policy_name, marker, group_name),
        Capabilities=["CAPABILITY_NAMED_IAM"], AdministrationRoleARN=admin_arn,
        ExecutionRoleName=wide_name,
        OperationPreferences={"FailureToleranceCount": 0, "MaxConcurrentCount": 1},
    )["OperationId"]
    switched = _operation(ctx, cf, stack_set, op_id)
    assert (switched["Action"], switched["Status"]) == ("UPDATE", "SUCCEEDED"), (
        f"the update naming a new execution role reads {switched['Action']!r} "
        f"{switched['Status']!r}"
    )
    assert switched["ExecutionRoleName"] == wide_name, (
        "the update naming a new execution role recorded a role name of length "
        f"{len(switched['ExecutionRoleName'])}"
    )
    assert switched["AdministrationRoleARN"] == admin_arn, (
        "the update recorded another administration role"
    )
    _settled(ctx, lambda: iam.get_group(GroupName=group_name)["Group"]["Arn"], group_arn)
    described = cf.describe_stack_set(StackSetName=stack_set)["StackSet"]
    assert described["ExecutionRoleName"] == wide_name, (
        "DescribeStackSet keeps a role name of length "
        f"{len(described['ExecutionRoleName'])} after the update named a new one"
    )

    # No ExecutionRoleName: the update runs under the role the stack set now holds.
    op_id = cf.update_stack_set(
        StackSetName=stack_set,
        TemplateBody=_template(policy_name, marker, group_name, attach=True),
        Capabilities=["CAPABILITY_NAMED_IAM"], AdministrationRoleARN=admin_arn,
        OperationPreferences={"FailureToleranceCount": 0, "MaxConcurrentCount": 1},
    )["OperationId"]
    kept = _operation(ctx, cf, stack_set, op_id)
    assert (kept["Action"], kept["Status"]) == ("UPDATE", "SUCCEEDED"), (
        f"the update naming no execution role reads {kept['Action']!r} {kept['Status']!r}: "
        f"{_reasons(cf, stack_set, op_id)!r}"
    )
    assert kept["ExecutionRoleName"] == wide_name, (
        "the update naming no execution role ran with a role name of length "
        f"{len(kept['ExecutionRoleName'])}, not the one the stack set holds"
    )
    _settled(ctx, lambda: _group_policy_arns(iam, group_name), [policy_arn])

    del_id = cf.delete_stack_instances(StackSetName=stack_set, Accounts=[ctx.account],
                                       Regions=[ctx.region], RetainStacks=False)["OperationId"]
    removed = _operation(ctx, cf, stack_set, del_id)
    assert (removed["Status"], removed["ExecutionRoleName"]) == ("SUCCEEDED", wide_name), (
        f"the instance delete ended {removed['Status']!r} under a role name of length "
        f"{len(removed['ExecutionRoleName'])}"
    )
    gone = _not_found(ctx, lambda: iam.get_group(GroupName=group_name))
    assert gone == ("NoSuchEntity", f"The group with name {group_name} cannot be found."), (
        f"reading the removed group gave {gone[0]!r} with a message of length {len(gone[1])}"
    )
    gone = _not_found(ctx, lambda: iam.get_policy(PolicyArn=policy_arn))
    assert gone == ("NoSuchEntity", f"Policy {policy_arn} was not found."), (
        f"reading the removed policy gave {gone[0]!r} with a message of length {len(gone[1])}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
