"""list-stack-group-resources-without-describe-stacks-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-stack-group-resources-without-describe-stacks-rejected"
GROUP = "cross-service"
SERVICES = ["cloudformation", "resource-groups"]

_IAM_DENIAL = "AccessDeniedException"
_LIST_REFUSED = ("ForbiddenException", "Forbidden")


def _gone_ok(undo, *absent_codes: str):
    """Cleanup wrapper: ``undo()`` may find the resource already gone, any other error raises."""

    def call() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in absent_codes:
                raise

    return call


def _settle(cf, stack_id, budget_s=300.0):
    """The stack's first status that no longer ends in _IN_PROGRESS, polled every 2 s."""
    stop = time.monotonic() + budget_s
    while True:
        status = cf.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
        if not status.endswith("_IN_PROGRESS"):
            return status
        if time.monotonic() > stop:
            raise AssertionError(f"stack is still {status!r} after {budget_s:.0f}s")
        time.sleep(2)


def _drop_stack(cf, stack_id):
    """DeleteStack, then fail unless the stack reaches DELETE_COMPLETE."""
    cf.delete_stack(StackName=stack_id)
    final = _settle(cf, stack_id)
    if final != "DELETE_COMPLETE":
        raise AssertionError(f"stack teardown finished as {final!r}")


def _stack_body(queue_name, group_name):
    """One queue plus a CLOUDFORMATION_STACK_1_0 group whose query names the same stack."""
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "Queue": {"Type": "AWS::SQS::Queue", "Properties": {"QueueName": queue_name}},
            "Group": {
                "Type": "AWS::ResourceGroups::Group",
                "Properties": {
                    "Name": group_name,
                    "ResourceQuery": {
                        "Type": "CLOUDFORMATION_STACK_1_0",
                        "Query": {"StackIdentifier": {"Ref": "AWS::StackId"},
                                  "ResourceTypeFilters": ["AWS::SQS::Queue"]},
                    },
                },
            },
        },
        "Outputs": {"Queue": {"Value": {"Fn::GetAtt": ["Queue", "Arn"]}},
                    "Group": {"Value": {"Fn::GetAtt": ["Group", "Arn"]}}},
    })


def _grant(group_arn, *, describe_stacks):
    """Everything listing a stack-based group needs, with or without cloudformation:DescribeStacks."""
    stack_reads = ["cloudformation:ListStackResources"]
    if describe_stacks:
        stack_reads.append("cloudformation:DescribeStacks")
    return json.dumps({"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Resource": group_arn,
         "Action": ["resource-groups:GetGroup", "resource-groups:ListGroupResources"]},
        {"Effect": "Allow", "Resource": "*", "Action": ["tag:GetResources", *stack_reads]},
    ]})


def _lister_role(ctx, iam, grant, partition):
    """A new role any principal of this account may assume, with ``grant`` as its inline policy."""
    name = ctx.unique_name("sim2real-xsvc-rgds-role-")
    trust = json.dumps({"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Action": "sts:AssumeRole",
        "Principal": {"AWS": f"arn:{partition}:iam::{ctx.account}:root"}}]})
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=trust,
                          Tags=[{"Key": "sim2real", "Value": name}])["Role"]["Arn"]
    ctx.on_cleanup(_gone_ok(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    iam.put_role_policy(RoleName=name, PolicyName="lister", PolicyDocument=grant)
    ctx.on_cleanup(_gone_ok(lambda: iam.delete_role_policy(RoleName=name, PolicyName="lister"),
                            "NoSuchEntity"))
    return name, arn


def _signed_as(ctx, sts, role_arn, session_name):
    """resource-groups and cloudformation clients for a new session of ``role_arn``."""
    wait = 1.0
    for attempt in range(10):
        try:
            c = sts.assume_role(RoleArn=role_arn, RoleSessionName=session_name)["Credentials"]
            break
        except ClientError as exc:
            # A just-created trust policy refuses AssumeRole until it propagates.
            if exc.response["Error"]["Code"] != "AccessDenied" or attempt == 9:
                raise
            time.sleep(wait)
            wait = min(2 * wait, 8.0)
    keys = {"aws_access_key_id": c["AccessKeyId"], "aws_secret_access_key": c["SecretAccessKey"],
            "aws_session_token": c["SessionToken"]}
    return ctx.client("resource-groups", creds=keys), ctx.client("cloudformation", creds=keys)


def _once_effective(call, refusal):
    """``call()`` retried while it still fails with ``refusal``, at most ten times with backoff."""
    wait = 1.0
    for attempt in range(10):
        try:
            return call()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != refusal or attempt == 9:
                raise
            time.sleep(wait)
            wait = min(2 * wait, 8.0)
    raise AssertionError("unreachable")


def _error_of(call):
    """The ``(Code, Message)`` ``call()`` fails with; a call that succeeds fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"].get("Code"), exc.response["Error"].get("Message")
    raise AssertionError(f"expected a refusal, got {answer!r}")


def _members(rg, group_arn):
    pages = rg.get_paginator("list_group_resources").paginate(Group=group_arn)
    return {"arns": {r["Identifier"]["ResourceArn"] for p in pages for r in p["Resources"]}}


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Listing a CloudFormation stack-based group needs cloudformation:DescribeStacks on the
    caller: without it ListGroupResources is refused, a twin holding it lists the stack's queue.

    Reference: https://docs.aws.amazon.com/ARG/latest/userguide/gettingstarted-prereqs-permissions.html
    """
    cf = ctx.client("cloudformation")
    iam = ctx.client("iam")
    sts = ctx.client("sts")
    rg = ctx.client("resource-groups")
    stack_name = ctx.unique_name("sim2real-xsvc-rgds-")
    queue_name = ctx.unique_name("sim2real-xsvc-rgds-q-")
    group_name = ctx.unique_name("sim2real-xsvc-rgds-g-")

    stack_id = cf.create_stack(StackName=stack_name,
                               TemplateBody=_stack_body(queue_name, group_name),
                               Tags=[{"Key": "sim2real", "Value": stack_name}])["StackId"]
    ctx.on_cleanup(lambda: _drop_stack(cf, stack_id))
    final = _settle(cf, stack_id)
    assert final == "CREATE_COMPLETE", f"stack finished as {final!r}"
    out = {o["OutputKey"]: o["OutputValue"]
           for o in cf.describe_stacks(StackName=stack_id)["Stacks"][0]["Outputs"]}
    scope = f"{re.escape(ctx.region)}:{re.escape(ctx.account)}"
    shapes = {
        "StackId": (stack_id, rf"arn:aws[a-z-]*:cloudformation:{scope}:stack/"
                              rf"{re.escape(stack_name)}/[0-9a-f-]{{36}}"),
        "Group": (out["Group"], rf"arn:aws[a-z-]*:resource-groups:{scope}:group/"
                                rf"{re.escape(group_name)}"),
        "Queue": (out["Queue"], rf"arn:aws[a-z-]*:sqs:{scope}:{re.escape(queue_name)}"),
    }
    for label, (value, shape) in shapes.items():
        assert re.fullmatch(shape, value), f"{label} does not have the ARN shape: {value!r}"
    partition = stack_id.split(":")[1]

    # The caller, who holds every permission, sees the queue once membership resolves.
    stop = time.monotonic() + 120.0
    while out["Queue"] not in _members(rg, out["Group"])["arns"]:
        assert time.monotonic() < stop, f"{out['Queue']!r} never became a member"
        time.sleep(2)

    # Two roles made together; only the second also holds cloudformation:DescribeStacks.
    role_name, role_arn = _lister_role(ctx, iam, _grant(out["Group"], describe_stacks=False),
                                       partition)
    _, full_arn = _lister_role(ctx, iam, _grant(out["Group"], describe_stacks=True), partition)

    session = ctx.unique_name("rgds-")
    rg_role, cf_role = _signed_as(ctx, sts, role_arn, session)
    # The policy is in effect once GetGroup, which it grants, is admitted.
    group = _once_effective(lambda: rg_role.get_group(Group=out["Group"]), _IAM_DENIAL)["Group"]
    assert group["Name"] == group_name, f"GetGroup as the role read {group!r}"
    # And the role itself is refused DescribeStacks on the stack the group names.
    caller = f"arn:{partition}:sts::{ctx.account}:assumed-role/{role_name}/{session}"
    stack_denial = _error_of(lambda: cf_role.describe_stacks(StackName=stack_id))
    want_denial = ("AccessDenied", f"User: {caller} is not authorized to perform: "
                                   f"cloudformation:DescribeStacks on resource: {stack_id} because "
                                   "no identity-based policy allows the "
                                   "cloudformation:DescribeStacks action")
    assert stack_denial == want_denial, f"DescribeStacks as the role: {stack_denial!r}"

    listed = _error_of(lambda: rg_role.list_group_resources(Group=out["Group"]))
    assert listed == _LIST_REFUSED, f"ListGroupResources without DescribeStacks: {listed!r}"

    # The twin holding DescribeStacks as well is admitted the identical call: the queue is listed.
    rg_full, cf_full = _signed_as(ctx, sts, full_arn, ctx.unique_name("rgds-"))
    stack = _once_effective(lambda: cf_full.describe_stacks(StackName=stack_id), "AccessDenied")
    assert stack["Stacks"][0]["StackId"] == stack_id, f"DescribeStacks as the twin: {stack!r}"
    seen = _members(rg_full, out["Group"])["arns"]
    assert seen == {out["Queue"]}, f"with DescribeStacks the role lists {sorted(seen)!r}"

if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
