"""deploy-listener-rule-template-rule-arn-ignored-service-mints-arn."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-listener-rule-template-rule-arn-ignored-service-mints-arn"
GROUP = "deploy"
SERVICES = ["cloudformation", "elbv2"]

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


# ---- Check-specific ----

_RULE_GONE = ("RuleNotFound", "One or more rules not found")


def _base(tag_value: str) -> dict:
    """An RFC 1918 VPC, two subnets in two zones, an internal ALB and its port-80 listener."""
    t = [{"Key": "sim2real", "Value": tag_value}]
    return {
        "Lan": {"Type": "AWS::EC2::VPC", "Properties": {"CidrBlock": "10.74.0.0/16", "Tags": t}},
        "LanOne": {"Type": "AWS::EC2::Subnet", "Properties": {
            "VpcId": {"Ref": "Lan"}, "CidrBlock": "10.74.1.0/24",
            "AvailabilityZone": {"Fn::Select": [0, {"Fn::GetAZs": ""}]}, "Tags": t}},
        "LanTwo": {"Type": "AWS::EC2::Subnet", "Properties": {
            "VpcId": {"Ref": "Lan"}, "CidrBlock": "10.74.2.0/24",
            "AvailabilityZone": {"Fn::Select": [1, {"Fn::GetAZs": ""}]}, "Tags": t}},
        "Fence": {"Type": "AWS::EC2::SecurityGroup", "Properties": {
            "GroupDescription": "sim2real rule balancer, no ingress", "VpcId": {"Ref": "Lan"},
            "Tags": t}},
        "Alb": {"Type": "AWS::ElasticLoadBalancingV2::LoadBalancer", "Properties": {
            "Type": "application", "Scheme": "internal",
            "Subnets": [{"Ref": "LanOne"}, {"Ref": "LanTwo"}], "SecurityGroups": [{"Ref": "Fence"}],
            "Tags": t}},
        "Http": {"Type": "AWS::ElasticLoadBalancingV2::Listener", "Properties": {
            "LoadBalancerArn": {"Ref": "Alb"}, "Port": 80, "Protocol": "HTTP",
            "DefaultActions": [{"Type": "fixed-response", "FixedResponseConfig": {
                "StatusCode": "404", "ContentType": "text/plain", "MessageBody": "none"}}]}},
    }


def _rule(priority: int, path: str, rule_arn=None) -> dict:
    props = {
        "ListenerArn": {"Ref": "Http"}, "Priority": priority,
        "Conditions": [{"Field": "path-pattern", "PathPatternConfig": {"Values": [path]}}],
        "Actions": [{"Type": "fixed-response", "FixedResponseConfig": {
            "StatusCode": "200", "ContentType": "text/plain", "MessageBody": path}}],
    }
    if rule_arn is not None:
        props["RuleArn"] = rule_arn
    return {"Type": "AWS::ElasticLoadBalancingV2::ListenerRule", "Properties": props}


def _template(tag_value: str, extra=None) -> str:
    """The listener with rule First at priority 10; ``extra`` adds rule Second."""
    resources = _base(tag_value)
    resources["First"] = _rule(10, "/first")
    outputs = {"ListenerRef": {"Value": {"Ref": "Http"}},
               "FirstRef": {"Value": {"Ref": "First"}},
               "FirstArn": {"Value": {"Fn::GetAtt": ["First", "RuleArn"]}}}
    if extra is not None:
        resources["Second"] = extra
        outputs["SecondArn"] = {"Value": {"Fn::GetAtt": ["Second", "RuleArn"]}}
    return json.dumps({"AWSTemplateFormatVersion": "2010-09-09", "Resources": resources,
                       "Outputs": outputs})


def _rules(elbv2, listener_arn: str) -> dict:
    """{RuleArn: Priority} of the listener's non-default rules, as DescribeRules lists them."""
    found, marker = {}, None
    while True:
        page = elbv2.describe_rules(ListenerArn=listener_arn, **({"Marker": marker} if marker else {}))
        found.update({r["RuleArn"]: r["Priority"] for r in page["Rules"] if not r["IsDefault"]})
        marker = page.get("NextMarker")
        if not marker:
            return found


@tags("axis:happy-path", "cap:c3", "concern:deploy", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A ListenerRule ignores a RuleArn its template supplies: the ARN is the service's to mint.

    The rule deploys under a new ARN DescribeRules lists and Fn::GetAtt RuleArn returns, and the
    claimed ARN names no rule.
    """
    cf = ctx.client("cloudformation")
    elbv2 = ctx.client("elbv2")
    stack = ctx.unique_name("sim2real-xsvc-rulearn-")

    stack_id = create_stack(ctx, cf, stack, _template(stack))
    status = wait_stack(cf, stack_id, timeout_s=900.0)
    assert status == "CREATE_COMPLETE", (
        f"stack ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    out = stack_outputs(cf, stack_id)
    listener = out["ListenerRef"]
    rules = until(lambda: _rules(elbv2, listener), bool)
    assert rules == {out["FirstRef"]: "10"}, f"listener rules {rules!r}, Ref {out['FirstRef']!r}"
    assert out["FirstArn"] == out["FirstRef"], (
        f"Fn::GetAtt RuleArn {out['FirstArn']!r} differs from Ref {out['FirstRef']!r}"
    )

    # A rule ARN under this listener's own path that ELB never minted.
    claimed = listener.replace(":listener/", ":listener-rule/", 1) + "/0123456789abcdef"
    cf.update_stack(StackName=stack_id, TemplateBody=_template(stack, _rule(20, "/second", claimed)))
    status = wait_stack(cf, stack_id, timeout_s=900.0)
    assert status == "UPDATE_COMPLETE", (
        f"update adding a rule with RuleArn ended {status!r}: "
        f"{decisive_rows(stack_events(cf, stack_id), 'Second')!r}"
    )
    second = stack_outputs(cf, stack_id)["SecondArn"]
    assert second != claimed, "Fn::GetAtt RuleArn returns the ARN the template claimed"
    rules = until(lambda: _rules(elbv2, listener), lambda x: len(x) == 2)
    assert rules == {out["FirstRef"]: "10", second: "20"}, (
        f"listener rules {rules!r}, Fn::GetAtt of the new rule {second!r}"
    )
    expect_error(lambda: elbv2.describe_rules(RuleArns=[claimed]), *_RULE_GONE)

    delete_stack(cf, stack_id)
    expect_error(lambda: elbv2.describe_rules(RuleArns=[second]), *_RULE_GONE)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
