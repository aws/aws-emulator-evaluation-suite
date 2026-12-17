"""deploy-classic-load-balancer-scheme-change-replaces-it-under-a-new-name."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-classic-load-balancer-scheme-change-replaces-it-under-a-new-name"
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


def _template(scheme):
    """A classic load balancer with a CloudFormation-generated name and a closed security group."""
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Parameters": {
            "VpcId": {"Type": "AWS::EC2::VPC::Id"},
            "SubnetId": {"Type": "AWS::EC2::Subnet::Id"},
        },
        "Resources": {
            "EdgeGroup": {"Type": "AWS::EC2::SecurityGroup", "Properties": {
                "GroupDescription": "sim2real classic load balancer front, no inbound rule",
                "VpcId": {"Ref": "VpcId"},
            }},
            "Edge": {"Type": "AWS::ElasticLoadBalancing::LoadBalancer", "Properties": {
                "Scheme": scheme,
                "Subnets": [{"Ref": "SubnetId"}],
                "SecurityGroups": [{"Ref": "EdgeGroup"}],
                "Listeners": [{"LoadBalancerPort": "80", "InstancePort": "80", "Protocol": "TCP"}],
                "Tags": [{"Key": "sim2real-role", "Value": "scheme-replacement"}],
            }},
        },
        "Outputs": {
            "EdgeName": {"Value": {"Ref": "Edge"}},
            "EdgeDns": {"Value": {"Fn::GetAtt": ["Edge", "DNSName"]}},
            "GroupId": {"Value": {"Ref": "EdgeGroup"}},
        },
    })


def _listed(elb, name):
    """The load balancer descriptions an account-wide paginated describe holds under ``name``."""
    return [d for d in paginate(elb, "describe_load_balancers", "LoadBalancerDescriptions")
            if d["LoadBalancerName"] == name]


def _generated_name(name, stack):
    """A generated ELB name: the stack name's start, a random suffix, at most 32 characters."""
    assert len(name) <= 32 and re.fullmatch(r"[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?", name), (
        f"generated load balancer name {name!r} is not a legal ELB name")
    assert name.startswith(stack[:8] + "-"), f"{name!r} lacks the stack prefix"
    assert re.fullmatch(r".+-[A-Za-z0-9]{12,13}", name), f"{name!r} lacks a random suffix"
    return name


def _view(desc):
    return {k: desc[k] for k in ("Scheme", "DNSName", "VPCId", "Subnets", "SecurityGroups")}


def _own_tags(elb, name):
    rows = elb.describe_tags(LoadBalancerNames=[name])["TagDescriptions"]
    assert [r["LoadBalancerName"] for r in rows] == [name], f"DescribeTags rows {rows!r}"
    return {t["Key"]: t["Value"] for t in rows[0]["Tags"] if not t["Key"].startswith("aws:")}


def _change_set(cf, change_set_id, timeout_s=120.0):
    """DescribeChangeSet once it leaves its pending states."""
    return until(lambda: cf.describe_change_set(ChangeSetName=change_set_id),
                 lambda d: d["Status"] in ("CREATE_COMPLETE", "FAILED"), timeout_s)


@tags("axis:happy-path", "cap:c3", "concern:deploy", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Changing Scheme on a stack's classic load balancer replaces it with a newly named one.

    The change set marks the replacement; ELB then serves the new scheme and the old name is gone.
    Reference: https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-elasticloadbalancing-loadbalancer.html
    """
    cf = ctx.client("cloudformation")
    elb = ctx.client("elb")
    net = ctx.network()
    subnet = net.subnet_ids[0]
    params = [{"ParameterKey": "VpcId", "ParameterValue": net.vpc_id},
              {"ParameterKey": "SubnetId", "ParameterValue": subnet}]
    stack = ctx.unique_name("sim2real-xsvc-clbscheme-")

    stack_id = create_stack(ctx, cf, stack, _template("internet-facing"), Parameters=params)
    arn = (rf"arn:aws[a-z-]*:cloudformation:{re.escape(ctx.region)}:{re.escape(ctx.account)}"
           rf":stack/{re.escape(stack)}/[0-9a-f]{{8}}(?:-[0-9a-f]{{4}}){{3}}-[0-9a-f]{{12}}")
    assert re.fullmatch(arn, stack_id), "StackId is not this stack's ARN"
    status = wait_stack(cf, stack_id)
    assert status == "CREATE_COMPLETE", f"stack create ended {status!r}"
    out = stack_outputs(cf, stack_id)
    first = _generated_name(out["EdgeName"], stack)
    assert re.fullmatch(r"sg-[0-9a-f]{8,17}", out["GroupId"]), "GroupId is not a security group id"
    physical = cf.describe_stack_resource(
        StackName=stack_id, LogicalResourceId="Edge")["StackResourceDetail"]["PhysicalResourceId"]
    assert physical == first, f"Ref {first!r} differs from the physical id {physical!r}"

    listed = until(lambda: _listed(elb, first), bool)
    want = {"Scheme": "internet-facing", "DNSName": out["EdgeDns"], "VPCId": net.vpc_id,
            "Subnets": [subnet], "SecurityGroups": [out["GroupId"]]}
    assert len(listed) == 1 and _view(listed[0]) == want, (
        f"ELB lists {[_view(d) for d in listed]!r} for {first!r}, expected {want!r}")
    assert not out["EdgeDns"].startswith("internal-"), (
        f"an internet-facing load balancer published {out['EdgeDns']!r}")
    first_tags = _own_tags(elb, first)
    assert first_tags == {"sim2real": stack, "sim2real-role": "scheme-replacement"}, first_tags

    # The change set states the replacement before anything changes.
    made = cf.create_change_set(
        StackName=stack_id, ChangeSetName=ctx.unique_name("sim2real-scheme-"),
        ChangeSetType="UPDATE", TemplateBody=_template("internal"), Parameters=params)
    plan = _change_set(cf, made["Id"])
    assert plan["Status"] == "CREATE_COMPLETE", f"change set ended {plan['Status']!r}"
    changes = [c["ResourceChange"] for c in plan["Changes"]]
    summary = [(c["LogicalResourceId"], c["Action"], c.get("Replacement")) for c in changes]
    assert summary == [("Edge", "Modify", "True")], f"change set plans {summary!r}"
    targets = {(d["Target"]["Attribute"], d["Target"].get("Name"),
                d["Target"].get("RequiresRecreation")) for d in changes[0]["Details"]}
    assert targets == {("Properties", "Scheme", "Always")}, f"change details {targets!r}"
    still = _listed(elb, first)
    assert [_view(d) for d in still] == [want], f"before execution ELB lists {still!r}"

    cf.execute_change_set(ChangeSetName=made["Id"])
    status = wait_stack(cf, stack_id)
    assert status == "UPDATE_COMPLETE", f"scheme update ended {status!r}"
    out2 = stack_outputs(cf, stack_id)
    second = _generated_name(out2["EdgeName"], stack)
    assert second != first, f"the replacement kept the name {first!r}"
    listed2 = until(lambda: _listed(elb, second), bool)
    want2 = {**want, "Scheme": "internal", "DNSName": out2["EdgeDns"]}
    assert len(listed2) == 1 and _view(listed2[0]) == want2, (
        f"ELB lists {[_view(d) for d in listed2]!r} for the replacement, expected {want2!r}")
    assert out2["EdgeDns"].startswith("internal-"), (
        f"an internal load balancer published {out2['EdgeDns']!r}")
    assert out2["GroupId"] == out["GroupId"], "the security group was replaced as well"
    assert _own_tags(elb, second) == first_tags, "the replacement lost its tags"

    # The replacement is created first; the old load balancer is deleted in the cleanup phase.
    rows = [(e["ResourceStatus"], e.get("PhysicalResourceId"))
            for e in stack_events(cf, stack_id) if e["LogicalResourceId"] == "Edge"
            and not e["ResourceStatus"].endswith("_IN_PROGRESS")]
    assert rows[-2:] == [("UPDATE_COMPLETE", second), ("DELETE_COMPLETE", first)], (
        f"load balancer event rows end {rows[-2:]!r}")
    until_raises(lambda: elb.describe_load_balancers(LoadBalancerNames=[first]))
    gone = ("LoadBalancerNotFound", f"There is no ACTIVE Load Balancer named '{first}'")
    expect_error(lambda: elb.describe_load_balancers(LoadBalancerNames=[first]), *gone)
    expect_error(lambda: elb.describe_tags(LoadBalancerNames=[first]),
                 "LoadBalancerNotFound", f"Cannot find Load Balancer {first}")

    delete_stack(cf, stack_id)
    until_raises(lambda: elb.describe_load_balancers(LoadBalancerNames=[second]))
    expect_error(lambda: elb.describe_load_balancers(LoadBalancerNames=[second]),
                 "LoadBalancerNotFound", f"There is no ACTIVE Load Balancer named '{second}'")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
