"""deploy-ec2-vpc-block-public-access-options-applies-to-vpcs-and-stack-delete-turns-off."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-ec2-vpc-block-public-access-options-applies-to-vpcs-and-stack-delete-turns-off"
GROUP = "deploy"
SERVICES = ["cloudformation", "ec2"]

# ---- CloudFormation helpers ----

_TERMINAL = frozenset({
    "CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED",
    "DELETE_COMPLETE", "DELETE_FAILED", "UPDATE_COMPLETE", "UPDATE_ROLLBACK_COMPLETE",
    "UPDATE_FAILED", "UPDATE_ROLLBACK_FAILED", "IMPORT_COMPLETE", "IMPORT_ROLLBACK_COMPLETE",
    "IMPORT_ROLLBACK_FAILED",
})
_DELETE_BUDGET_S = 600.0  # per stack, sized to fit the suite's cleanup budget
def paginate(client, op, key, **kw):
    """Every item under ``key`` across all pages of ``op``; presence and absence read every page.

    A ``key`` the operation's output does not declare fails instead of reading as [].
    """
    model = client.meta.service_model.operation_model(client.meta.method_to_api_mapping[op])
    assert key in model.output_shape.members, f"{op} output has no member {key!r}"
    return [x for page in client.get_paginator(op).paginate(**kw) for x in page.get(key, [])]


def wait_stack(cf, stack_id, terminal=_TERMINAL, timeout_s=300.0):
    """Poll DescribeStacks by StackId every 2 s until a status in ``terminal``; return it.

    Every error propagates: no ClientError ever stands for "done" or "gone".
    """
    deadline = time.monotonic() + timeout_s
    while True:
        status = cf.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
        if status in terminal:
            return status
        if time.monotonic() > deadline:
            raise AssertionError(f"stack {stack_id} still {status!r} after {timeout_s:.0f}s")
        time.sleep(2)


def delete_stack(cf, stack_id):
    """Delete by StackId within one deadline; raise unless DELETE_COMPLETE. Safe to call twice.

    A stack still creating or updating is first waited out; a failure names each resource's reason.
    """
    deadline = time.monotonic() + _DELETE_BUDGET_S
    status = cf.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
    if status == "DELETE_COMPLETE":
        return
    if status.endswith("_IN_PROGRESS") and status not in ("DELETE_IN_PROGRESS",
                                                          "REVIEW_IN_PROGRESS"):
        wait_stack(cf, stack_id, _TERMINAL, deadline - time.monotonic())
    cf.delete_stack(StackName=stack_id)
    status = wait_stack(cf, stack_id, {"DELETE_COMPLETE", "DELETE_FAILED"},
                        deadline - time.monotonic())
    if status != "DELETE_COMPLETE":
        events = stack_events(cf, stack_id)
        starts = [i for i, e in enumerate(events) if e.get("PhysicalResourceId") == stack_id
                  and e["ResourceStatus"] == "DELETE_IN_PROGRESS"]
        failed = [(e["LogicalResourceId"], e.get("ResourceStatusReason"))
                  for e in events[starts[-1] if starts else 0:]
                  if e["ResourceStatus"] == "DELETE_FAILED"]
        raise AssertionError(f"stack {stack_id} delete ended {status!r}: {failed!r}")


def _bounded(ctx, timeout_s):
    """timeout_s, cut to the time the runner has left less 10 s, so the wait fails first."""
    left = ctx.time_left()
    return timeout_s if left is None else max(1.0, min(timeout_s, left - 10.0))


def until(ctx, fn, done, timeout_s=90.0):
    """Poll ``fn()`` every 2 s until ``done(result)`` (an eventually consistent list); return it.

    Assert on the result afterwards; a result never done past the deadline fails.
    """
    timeout_s = _bounded(ctx, timeout_s)
    deadline = time.monotonic() + timeout_s
    while True:
        result = fn()
        if done(result):
            return result
        if time.monotonic() > deadline:
            raise AssertionError(f"not settled after {timeout_s:.0f}s: {result!r}")
        time.sleep(2)


def delete_stack_named(cf, name, stack_id=None):
    """delete_stack by ``stack_id``, else by the StackId DescribeStacks(StackName=name) returns.

    A ``name`` CloudFormation never accepted ("does not exist") is nothing to delete; the
    client's own ``ClientError`` keeps the helper free of imports.
    """
    if stack_id is None:
        try:
            stack_id = cf.describe_stacks(StackName=name)["Stacks"][0]["StackId"]
        except cf.exceptions.ClientError as exc:
            err = exc.response["Error"]
            if (err.get("Code"), err.get("Message")) == (
                    "ValidationError", f"Stack with id {name} does not exist"):
                return
            raise
    delete_stack(cf, stack_id)


def create_stack(ctx, cf, name, template, **kw):
    """CreateStack tagged sim2real=<name> (propagates to every taggable resource); cleanup first.

    ``name`` comes from ctx.unique_name("sim2real-..."), so the tag value is unique per run. The
    cleanup is registered before the call: a stack AWS accepted is deleted even if the call raises.
    """
    created = {}
    ctx.on_cleanup(lambda: delete_stack_named(cf, name, created.get("StackId")))
    created["StackId"] = cf.create_stack(
        StackName=name, TemplateBody=template, Tags=[{"Key": "sim2real", "Value": name}], **kw
    )["StackId"]
    return created["StackId"]


def stack_outputs(cf, stack_id):
    """The stack's Outputs as {OutputKey: OutputValue}."""
    stack = cf.describe_stacks(StackName=stack_id)["Stacks"][0]
    return {o["OutputKey"]: o["OutputValue"] for o in stack.get("Outputs", [])}


def stack_events(cf, stack_id):
    """Every DescribeStackEvents row of the stack, oldest first."""
    return paginate(cf, "describe_stack_events", "StackEvents", StackName=stack_id)[::-1]


def decisive_rows(events, *logical_ids):
    """``(logical id, status)`` of each non-IN_PROGRESS row, oldest first (subsequence asserts)."""
    return [
        (e["LogicalResourceId"], e["ResourceStatus"]) for e in events
        if not e["ResourceStatus"].endswith("_IN_PROGRESS")
        and (not logical_ids or e["LogicalResourceId"] in logical_ids)
    ]


# ---- Check-specific: the template, then run(). ----

_MODE = "block-ingress"
_SETTLE_S = 600.0  # a mode change stays update-in-progress for minutes


def _bpa_template():
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {"Guard": {"Type": "AWS::EC2::VPCBlockPublicAccessOptions",
                                "Properties": {"InternetGatewayBlockMode": _MODE}}},
        "Outputs": {
            "GuardRef": {"Value": {"Ref": "Guard"}},
            "GuardAccount": {"Value": {"Fn::GetAtt": ["Guard", "AccountId"]}},
            "GuardExclusions": {"Value": {"Fn::GetAtt": ["Guard", "ExclusionsAllowed"]}},
        },
    })


def _options(ec2):
    return ec2.describe_vpc_block_public_access_options()["VpcBlockPublicAccessOptions"]


def _settled(ctx, ec2, mode):
    """Poll the account options until ``mode`` is in force and no update is running."""
    return until(ctx,
        lambda: _options(ec2),
        lambda o: (o.get("InternetGatewayBlockMode"), o.get("State")) == (mode, "update-complete"),
        timeout_s=_SETTLE_S,
    )


def _restore(ctx, ec2, mode):
    """Put the account back to ``mode`` once any running update has finished."""
    current = until(ctx, lambda: _options(ec2), lambda o: o.get("State") != "update-in-progress",
                    timeout_s=_SETTLE_S)
    if current.get("InternetGatewayBlockMode") != mode:
        ec2.modify_vpc_block_public_access_options(InternetGatewayBlockMode=mode)
        _settled(ctx, ec2, mode)


def _vpc_mode(ec2, vpc_id):
    vpcs = ec2.describe_vpcs(VpcIds=[vpc_id])["Vpcs"]
    return vpcs[0].get("BlockPublicAccessStates", {}).get("InternetGatewayBlockMode")


def _delete_vpc(ec2, vpc_id):
    try:
        ec2.delete_vpc(VpcId=vpc_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "InvalidVpcID.NotFound":
            raise


# resource:account-singleton — the Region's VPC BPA mode is read first, set to off for the
# check and restored on cleanup.
@tags("axis:happy-path", "cap:c3", "concern:deploy", "concern:representation", "plane:control",
      "resource:account-singleton:vpc-block-public-access")
def run(ctx) -> None:
    """A CloudFormation VPC BPA options resource sets the Region's mode and every VPC reports it.

    Ref and AccountId are the account; deleting the stack turns the mode off again, on the
    account options and on the same VPC.
    """
    cf = ctx.client("cloudformation")
    ec2 = ctx.client("ec2")
    stack = ctx.unique_name("sim2real-cfnbpa-")

    before = until(ctx, lambda: _options(ec2), lambda o: o.get("State") != "update-in-progress",
                   timeout_s=_SETTLE_S)
    prior = before.get("InternetGatewayBlockMode")
    ctx.on_cleanup(lambda: _restore(ctx, ec2, prior))
    # Start from mode off whatever the Region held, so the stack's change is observable.
    if prior != "off":
        ec2.modify_vpc_block_public_access_options(InternetGatewayBlockMode="off")
    until(ctx, lambda: _options(ec2),
          lambda o: (o.get("InternetGatewayBlockMode") == "off"
                     and o.get("State") != "update-in-progress"),
          timeout_s=_SETTLE_S)

    vpc_id = ec2.create_vpc(CidrBlock="10.91.0.0/24", TagSpecifications=[{
        "ResourceType": "vpc", "Tags": [{"Key": "sim2real", "Value": stack}]}])["Vpc"]["VpcId"]
    ctx.on_cleanup(lambda: _delete_vpc(ec2, vpc_id))
    seen = until(ctx, lambda: _vpc_mode(ec2, vpc_id), lambda m: m is not None)
    assert seen == "off", f"a new VPC reports BPA mode {seen!r} before the stack"

    stack_id = create_stack(ctx, cf, stack, _bpa_template())
    status = wait_stack(cf, stack_id, timeout_s=_SETTLE_S)
    assert status == "CREATE_COMPLETE", (
        f"stack ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    out = stack_outputs(cf, stack_id)
    applied = _settled(ctx, ec2, _MODE)
    assert applied.get("AwsAccountId") == ctx.account, "the options name another account"
    assert (out["GuardRef"], out["GuardAccount"]) == (ctx.account, ctx.account), (
        "Ref and GetAtt AccountId are not this account's id"
    )
    assert out["GuardExclusions"] == applied.get("ExclusionsAllowed"), (
        f"GetAtt ExclusionsAllowed {out['GuardExclusions']!r}, "
        f"EC2 says {applied.get('ExclusionsAllowed')!r}"
    )
    blocked = until(ctx, lambda: _vpc_mode(ec2, vpc_id), lambda m: m == _MODE)
    assert blocked == _MODE, f"the VPC reports {blocked!r} under the stack's {_MODE!r}"

    delete_stack(cf, stack_id)
    off = _settled(ctx, ec2, "off")
    assert off.get("InternetGatewayBlockMode") == "off", f"options after stack delete {off!r}"
    cleared = until(ctx, lambda: _vpc_mode(ec2, vpc_id), lambda m: m == "off")
    assert cleared == "off", f"the VPC reports {cleared!r} after the stack delete"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
