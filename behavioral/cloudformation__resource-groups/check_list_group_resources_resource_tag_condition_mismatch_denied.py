"""list-group-resources-resource-tag-condition-mismatch-denied."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-group-resources-resource-tag-condition-mismatch-denied"
GROUP = "cross-service"
SERVICES = ["cloudformation", "resource-groups"]

_GATE_KEY = "sim2real-gate"
_DENIED = "AccessDeniedException"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _stack_status(cf, stack_id, wanted, budget_s):
    """Poll the stack until its status is in ``wanted`` or any other terminal status; return it."""
    deadline = time.monotonic() + budget_s
    while True:
        status = cf.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
        if status in wanted or status.endswith(("_COMPLETE", "_FAILED")):
            return status
        if time.monotonic() > deadline:
            raise AssertionError(f"stack still {status!r} after {budget_s:.0f}s")
        time.sleep(2)


def _remove_stack(cf, stack_id):
    """Delete the stack and require DELETE_COMPLETE, so neither the queue nor the group remains."""
    cf.delete_stack(StackName=stack_id)
    status = _stack_status(cf, stack_id, {"DELETE_COMPLETE", "DELETE_FAILED"}, 300.0)
    if status != "DELETE_COMPLETE":
        raise AssertionError(f"stack delete ended {status!r}")


def _template(queue_name, group_name, gate_value):
    """A queue and a stack-based group over this same stack, the group tagged for the gate."""
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "MemberQueue": {"Type": "AWS::SQS::Queue",
                            "Properties": {"QueueName": queue_name}},
            "StackGroup": {
                "Type": "AWS::ResourceGroups::Group",
                "Properties": {
                    "Name": group_name,
                    "ResourceQuery": {
                        "Type": "CLOUDFORMATION_STACK_1_0",
                        "Query": {"ResourceTypeFilters": ["AWS::SQS::Queue"],
                                  "StackIdentifier": {"Ref": "AWS::StackId"}},
                    },
                    "Tags": [{"Key": _GATE_KEY, "Value": gate_value}],
                },
            },
        },
        "Outputs": {"QueueArn": {"Value": {"Fn::GetAtt": ["MemberQueue", "Arn"]}},
                    "GroupArn": {"Value": {"Fn::GetAtt": ["StackGroup", "Arn"]}}},
    })


def _policy(group_arn, required_value):
    """GetGroup unconditioned; ListGroupResources only where the group's gate tag equals the value."""
    return json.dumps({"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": ["tag:GetResources", "cloudformation:DescribeStacks",
                                       "cloudformation:ListStackResources"], "Resource": "*"},
        {"Effect": "Allow", "Action": "resource-groups:GetGroup", "Resource": group_arn},
        {"Effect": "Allow", "Action": "resource-groups:ListGroupResources", "Resource": group_arn,
         "Condition": {"StringEquals": {f"aws:ResourceTag/{_GATE_KEY}": required_value}}},
    ]})


def _role(ctx, iam, policy, partition):
    """``(name, arn)`` of a new role this account may assume, carrying ``policy`` inline."""
    name = ctx.unique_name("sim2real-xsvc-rgcond-role-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Action": "sts:AssumeRole",
        "Principal": {"AWS": f"arn:{partition}:iam::{ctx.account}:root"}}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": name}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    iam.put_role_policy(RoleName=name, PolicyName="gate", PolicyDocument=policy)
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=name, PolicyName="gate"),
                             "NoSuchEntity"))
    return name, arn


def _session_client(ctx, sts, role_arn, session):
    """A resource-groups client signing as a fresh session of the role (trust propagation retried)."""
    pause = 1.0
    for attempt in range(10):
        try:
            creds = sts.assume_role(RoleArn=role_arn, RoleSessionName=session)["Credentials"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDenied" or attempt == 9:
                raise
            time.sleep(pause)
            pause = min(pause * 2, 8.0)
    return ctx.client("resource-groups", creds={
        "aws_access_key_id": creds["AccessKeyId"],
        "aws_secret_access_key": creds["SecretAccessKey"],
        "aws_session_token": creds["SessionToken"],
    })


def _retry_denied(fn, code):
    """``fn()`` once it stops answering ``code``, the error a policy not yet in effect gives."""
    pause = 1.0
    for attempt in range(10):
        try:
            return fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != code or attempt == 9:
                raise
            time.sleep(pause)
            pause = min(pause * 2, 8.0)
    raise AssertionError("unreachable")


def _refusal(fn):
    """``(code, message)`` of the error ``fn()`` raises; a success fails the check."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"].get("Code"), exc.response["Error"].get("Message")
    raise AssertionError(f"the call was expected to be refused but returned {result!r}")


def _member_arns(rg, group_arn):
    pages = rg.get_paginator("list_group_resources").paginate(Group=group_arn)
    return {r["Identifier"]["ResourceArn"] for p in pages for r in p["Resources"]}


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """ListGroupResources is refused when the grant's aws:ResourceTag condition differs from the
    stack-based group's tag, while a twin grant naming that tag value lists the stack's queue.

    Reference: https://docs.aws.amazon.com/ARG/latest/userguide/gettingstarted-prereqs-permissions.html
    """
    cf = ctx.client("cloudformation")
    iam = ctx.client("iam")
    sts = ctx.client("sts")
    rg = ctx.client("resource-groups")
    stack = ctx.unique_name("sim2real-xsvc-rgcond-")
    queue_name = ctx.unique_name("sim2real-xsvc-rgcond-q-")
    group_name = ctx.unique_name("sim2real-xsvc-rgcond-g-")
    gate_value = ctx.unique_name("open-")
    wrong_value = ctx.unique_name("closed-")

    stack_id = cf.create_stack(StackName=stack, TemplateBody=_template(queue_name, group_name,
                                                                       gate_value),
                               Tags=[{"Key": "sim2real", "Value": stack}])["StackId"]
    ctx.on_cleanup(lambda: _remove_stack(cf, stack_id))
    status = _stack_status(cf, stack_id, {"CREATE_COMPLETE"}, 300.0)
    assert status == "CREATE_COMPLETE", f"stack ended {status!r}"
    outputs = {o["OutputKey"]: o["OutputValue"]
               for o in cf.describe_stacks(StackName=stack_id)["Stacks"][0]["Outputs"]}
    queue_arn, group_arn = outputs["QueueArn"], outputs["GroupArn"]
    where = f"{re.escape(ctx.region)}:{re.escape(ctx.account)}"
    stack_shape = rf"arn:aws[a-z-]*:cloudformation:{where}:stack/{re.escape(stack)}/[0-9a-f-]{{36}}"
    assert re.fullmatch(stack_shape, stack_id), f"StackId is not a stack ARN: {stack_id!r}"
    group_shape = rf"arn:aws[a-z-]*:resource-groups:{where}:group/{re.escape(group_name)}"
    assert re.fullmatch(group_shape, group_arn), f"GroupArn is not a group ARN: {group_arn!r}"
    queue_shape = rf"arn:aws[a-z-]*:sqs:{where}:{re.escape(queue_name)}"
    assert re.fullmatch(queue_shape, queue_arn), f"QueueArn is not a queue ARN: {queue_arn!r}"
    partition = stack_id.split(":")[1]

    # The caller's own view: the group lists the stack's queue once membership resolves.
    deadline = time.monotonic() + 120.0
    while queue_arn not in _member_arns(rg, group_arn):
        assert time.monotonic() < deadline, f"{queue_arn!r} never listed as a member"
        time.sleep(2)

    # Twin roles made together, differing only in the tag value their condition requires.
    closed_role = _role(ctx, iam, _policy(group_arn, wrong_value), partition)
    open_role = _role(ctx, iam, _policy(group_arn, gate_value), partition)

    session = ctx.unique_name("rgcond-")
    gated = _session_client(ctx, sts, closed_role[1], session)
    # GetGroup, granted by the same policy, is admitted: the policy is in effect for this session.
    got = _retry_denied(lambda: gated.get_group(Group=group_arn), _DENIED)
    assert got["Group"]["GroupArn"] == group_arn, f"GetGroup answered {got['Group']!r}"

    refused = _refusal(lambda: gated.list_group_resources(Group=group_arn))
    caller = f"arn:{partition}:sts::{ctx.account}:assumed-role/{closed_role[0]}/{session}"
    want = (_DENIED, f"User: {caller} is not authorized to perform: "
                     f"resource-groups:ListGroupResources on resource: {group_arn} because no "
                     "identity-based policy allows the resource-groups:ListGroupResources action")
    assert refused == want, f"ListGroupResources answered {refused!r}, expected {want!r}"

    # The twin whose condition names the group's own tag value is admitted the identical call.
    admitted = _session_client(ctx, sts, open_role[1], ctx.unique_name("rgcond-"))
    got = _retry_denied(lambda: admitted.get_group(Group=group_arn), _DENIED)
    assert got["Group"]["GroupArn"] == group_arn, f"GetGroup answered {got['Group']!r}"
    listed = _member_arns(admitted, group_arn)
    assert listed == {queue_arn}, f"the matching condition lists {sorted(listed)!r}"

if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
