"""deploy-firewall-config-resource-id-change-replaces-config."""

from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-firewall-config-resource-id-change-replaces-config"
GROUP = "deploy"
SERVICES = ["cloudformation", "route53resolver"]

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


def until(fn, done, timeout_s=90.0):
    """Poll ``fn()`` every 2 s until ``done(result)`` (an eventually consistent list); return it.

    Assert on the result afterwards; a result never done past the deadline fails.
    """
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


def is_subsequence(want, rows):
    """True when ``want`` occurs in ``rows`` in order (gaps allowed)."""
    it = iter(rows)
    return all(w in it for w in want)


# ---- Check-specific: the template, then run(). ----

_TEMPLATE = json.dumps({
    "AWSTemplateFormatVersion": "2010-09-09",
    "Parameters": {"VpcId": {"Type": "String"}},
    "Resources": {"Config": {"Type": "AWS::Route53Resolver::FirewallConfig", "Properties": {
        "ResourceId": {"Ref": "VpcId"},
        "FirewallFailOpen": "ENABLED",
    }}},
    "Outputs": {
        "ConfigRef": {"Value": {"Ref": "Config"}},
        "ConfigId": {"Value": {"Fn::GetAtt": ["Config", "Id"]}},
    },
})


def _teardown(undo, *not_found):
    """A cleanup running ``undo()`` where a failed delete raises unless the code is not-found."""

    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _create_vpc(ctx, ec2, cidr):
    name = ctx.unique_name("sim2real-xsvc-fwcfg-vpc-")
    vpc_id = ec2.create_vpc(
        CidrBlock=cidr,
        TagSpecifications=[{"ResourceType": "vpc", "Tags": [
            {"Key": "Name", "Value": name}, {"Key": "sim2real", "Value": name}]}],
    )["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_vpc(VpcId=vpc_id), "InvalidVpcID.NotFound"))
    ec2.get_waiter("vpc_available").wait(VpcIds=[vpc_id], WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    return vpc_id


def _param(vpc_id):
    return [{"ParameterKey": "VpcId", "ParameterValue": vpc_id}]


@tags("axis:happy-path", "cap:c4", "concern:deploy", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Changing a stack FirewallConfig's ResourceId replaces it: the new VPC fails open, the old resets.

    Ref becomes the new VPC's firewall-config ARN; after the stack delete both VPCs read DISABLED.
    """
    cf = ctx.client("cloudformation")
    ec2 = ctx.client("ec2")
    r53r = ctx.client("route53resolver")
    first = _create_vpc(ctx, ec2, "10.81.0.0/16")
    second = _create_vpc(ctx, ec2, "10.82.0.0/16")

    def fail_open(vpc_id):
        return r53r.get_firewall_config(ResourceId=vpc_id)["FirewallConfig"]["FirewallFailOpen"]

    start = (fail_open(first), fail_open(second))
    assert start == ("DISABLED", "DISABLED"), f"new VPCs read FirewallFailOpen {start!r}"

    stack_id = create_stack(ctx, cf, ctx.unique_name("sim2real-xsvc-fwcfg-move-"), _TEMPLATE,
                            Parameters=_param(first))
    status = wait_stack(cf, stack_id)
    assert status == "CREATE_COMPLETE", (
        f"stack ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    partition = stack_id.split(":")[1]
    prefix = f"arn:{partition}:route53resolver:{ctx.region}:{ctx.account}:firewall-config/"
    before = stack_outputs(cf, stack_id)
    config = r53r.get_firewall_config(ResourceId=first)["FirewallConfig"]
    assert re.fullmatch(r"rslvr-fc-[0-9a-f]+", config["Id"]), f"config id {config['Id']!r}"
    seen = (before["ConfigRef"], before["ConfigId"], config["FirewallFailOpen"])
    assert seen == (prefix + first, config["Id"], "ENABLED"), f"(Ref, GetAtt Id, FailOpen) {seen!r}"

    cf.update_stack(StackName=stack_id, TemplateBody=_TEMPLATE, Parameters=_param(second))
    status = wait_stack(cf, stack_id)
    assert status == "UPDATE_COMPLETE", (
        f"ResourceId update ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    rows = decisive_rows(stack_events(cf, stack_id), "Config")
    want = [("Config", "UPDATE_COMPLETE"), ("Config", "DELETE_COMPLETE")]
    assert is_subsequence(want, rows), f"Config events {rows!r} lack {want!r}"
    after = stack_outputs(cf, stack_id)
    moved = r53r.get_firewall_config(ResourceId=second)["FirewallConfig"]
    assert re.fullmatch(r"rslvr-fc-[0-9a-f]+", moved["Id"]), f"config id {moved['Id']!r}"
    seen = (after["ConfigRef"], after["ConfigId"], moved["ResourceId"], moved["FirewallFailOpen"])
    want_seen = (prefix + second, moved["Id"], second, "ENABLED")
    assert seen == want_seen, f"replacement (Ref, GetAtt Id, ResourceId, FailOpen) {seen!r}"
    assert moved["Id"] != config["Id"], f"the replacement kept config id {config['Id']!r}"
    physical = cf.describe_stack_resource(
        StackName=stack_id, LogicalResourceId="Config"
    )["StackResourceDetail"]["PhysicalResourceId"]
    assert physical == prefix + second, f"stack resource id {physical!r}"
    # Deleting the replaced resource restores the old VPC's default.
    old = until(lambda: fail_open(first), lambda v: v == "DISABLED")
    assert old == "DISABLED", f"the old VPC reads FirewallFailOpen {old!r} after the replacement"
    listed = until(
        lambda: {c["ResourceId"]: c["FirewallFailOpen"]
                 for c in paginate(r53r, "list_firewall_configs", "FirewallConfigs")
                 if c["ResourceId"] in (first, second)},
        lambda m: m.get(second) == "ENABLED" and m.get(first, "DISABLED") == "DISABLED",
    )
    assert listed.get(second) == "ENABLED", f"ListFirewallConfigs shows {listed!r}"

    delete_stack(cf, stack_id)
    end = until(lambda: (fail_open(first), fail_open(second)), lambda v: v == ("DISABLED", "DISABLED"))
    assert end == ("DISABLED", "DISABLED"), f"after the stack delete the VPCs read {end!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
