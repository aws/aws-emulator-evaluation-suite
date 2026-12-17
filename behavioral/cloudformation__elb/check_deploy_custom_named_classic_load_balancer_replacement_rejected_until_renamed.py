"""deploy-custom-named-classic-load-balancer-replacement-rejected-until-renamed."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-custom-named-classic-load-balancer-replacement-rejected-until-renamed"
GROUP = "deploy"
SERVICES = ["cloudformation", "elb"]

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


def until_raises(fn, timeout_s=90.0):
    """Poll ``fn()`` every 2 s until it raises a ClientError (an eventually consistent delete).

    Grade the error afterwards with expect_error; a success past the deadline fails.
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


def expect_error(fn, code, message, undo=None):
    """Assert ``fn()`` raises exactly ``(code, message)``.

    On an unexpected success ``undo(result)`` registers the cleanup before the failure is raised.
    """
    try:
        result = fn()
    except ClientError as exc:
        got = (exc.response["Error"].get("Code"), exc.response["Error"].get("Message"))
        assert got == (code, message), f"expected {(code, message)!r}, got {got!r}"
        return
    if undo is not None:
        undo(result)
    raise AssertionError(f"expected {code} but the call succeeded: {result!r}")


# ---- Check-specific: the template, then run(). ----


def _template(name, scheme):
    """A classic load balancer named ``name`` with a security group that admits nothing."""
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Parameters": {
            "VpcId": {"Type": "AWS::EC2::VPC::Id"},
            "SubnetId": {"Type": "AWS::EC2::Subnet::Id"},
        },
        "Resources": {
            "Closed": {"Type": "AWS::EC2::SecurityGroup", "Properties": {
                "GroupDescription": "sim2real named classic load balancer, no inbound rule",
                "VpcId": {"Ref": "VpcId"},
            }},
            "Named": {"Type": "AWS::ElasticLoadBalancing::LoadBalancer", "Properties": {
                "LoadBalancerName": name,
                "Scheme": scheme,
                "Subnets": [{"Ref": "SubnetId"}],
                "SecurityGroups": [{"Ref": "Closed"}],
                "Listeners": [{"LoadBalancerPort": "8080", "InstancePort": "8080",
                               "Protocol": "TCP"}],
            }},
        },
        "Outputs": {"NamedRef": {"Value": {"Ref": "Named"}}},
    })


def _by_name(elb, name):
    """Every description an account-wide paginated describe lists under ``name``."""
    return [d for d in paginate(elb, "describe_load_balancers", "LoadBalancerDescriptions")
            if d["LoadBalancerName"] == name]


def _identity(desc):
    return (desc["LoadBalancerName"], desc["Scheme"], desc["DNSName"], desc["CreatedTime"])


@tags("axis:rejection", "cap:c3", "concern:deploy", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A stack update needing to replace a custom-named classic load balancer fails and rolls back.

    The load balancer keeps its name, scheme and creation time; the same update under a new name
    replaces it, and the old name is then gone from ELB.
    """
    cf = ctx.client("cloudformation")
    elb = ctx.client("elb")
    net = ctx.network()
    params = [{"ParameterKey": "VpcId", "ParameterValue": net.vpc_id},
              {"ParameterKey": "SubnetId", "ParameterValue": net.subnet_ids[-1]}]
    kept = ctx.unique_name("sim2real-clbk-")
    renamed = ctx.unique_name("sim2real-clbr-")
    stack = ctx.unique_name("sim2real-xsvc-clbnamed-")

    stack_id = create_stack(ctx, cf, stack, _template(kept, "internal"), Parameters=params)
    status = wait_stack(cf, stack_id)
    assert status == "CREATE_COMPLETE", f"stack create ended {status!r}"
    before = until(lambda: _by_name(elb, kept), bool)
    assert len(before) == 1 and before[0]["Scheme"] == "internal", (
        f"ELB lists {[_identity(d) for d in before]!r} for {kept!r}")
    assert stack_outputs(cf, stack_id) == {"NamedRef": kept}

    # Scheme is create-only, and the name is fixed: CloudFormation cannot create the replacement.
    seen = len(stack_events(cf, stack_id))
    cf.update_stack(StackName=stack_id, TemplateBody=_template(kept, "internet-facing"),
                    Parameters=params)
    status = wait_stack(cf, stack_id)
    assert status == "UPDATE_ROLLBACK_COMPLETE", f"the refused update ended {status!r}"
    rows = [(e["LogicalResourceId"], e["ResourceStatus"])
            for e in stack_events(cf, stack_id)[seen:]
            if e["LogicalResourceId"] != stack and not e["ResourceStatus"].endswith("_IN_PROGRESS")]
    # The update fails on the load balancer, and the rollback restores its prior properties.
    assert rows == [("Named", "UPDATE_FAILED"), ("Named", "UPDATE_COMPLETE")], (
        f"the refused update recorded {rows!r}")
    after = _by_name(elb, kept)
    assert [_identity(d) for d in after] == [_identity(before[0])], (
        f"the refused update changed the load balancer: {[_identity(d) for d in after]!r}")
    assert stack_outputs(cf, stack_id) == {"NamedRef": kept}

    # Positive control: the identical scheme change under a new name replaces the load balancer.
    cf.update_stack(StackName=stack_id, TemplateBody=_template(renamed, "internet-facing"),
                    Parameters=params)
    status = wait_stack(cf, stack_id)
    assert status == "UPDATE_COMPLETE", f"the renamed update ended {status!r}"
    assert stack_outputs(cf, stack_id) == {"NamedRef": renamed}
    fresh = until(lambda: _by_name(elb, renamed), bool)
    assert len(fresh) == 1 and fresh[0]["Scheme"] == "internet-facing", (
        f"ELB lists {[_identity(d) for d in fresh]!r} for {renamed!r}")
    until_raises(lambda: elb.describe_load_balancers(LoadBalancerNames=[kept]))
    kept_gone = ("LoadBalancerNotFound", f"There is no ACTIVE Load Balancer named '{kept}'")
    expect_error(lambda: elb.describe_load_balancers(LoadBalancerNames=[kept]), *kept_gone)

    delete_stack(cf, stack_id)
    until_raises(lambda: elb.describe_load_balancers(LoadBalancerNames=[renamed]))
    renamed_gone = ("LoadBalancerNotFound", f"There is no ACTIVE Load Balancer named '{renamed}'")
    expect_error(lambda: elb.describe_load_balancers(LoadBalancerNames=[renamed]), *renamed_gone)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
