"""deploy-listener-template-listener-arn-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-listener-template-listener-arn-rejected"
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
_HANDLER_REASON = re.compile(
    r'^Resource handler returned message: "(?P<message>.*)" '
    r"\(RequestToken: [0-9a-f-]+, HandlerErrorCode: (?P<code>[A-Za-z]+)\)$",
    re.DOTALL,
)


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


def failed_reason(events, logical_id, status="CREATE_FAILED"):
    """The reason on the single ``status`` row of ``logical_id``: never an *_IN_PROGRESS row."""
    rows = [e.get("ResourceStatusReason") for e in events
            if e["LogicalResourceId"] == logical_id and e["ResourceStatus"] == status]
    assert len(rows) == 1, f"expected one {status} row for {logical_id}, got {rows!r}"
    return rows[0]


def masked(text, account, *names):
    """``text`` masking only Request ID, RequestToken, SDK Attempt Count, account, run names."""
    text = re.sub(r"((?:Extended )?Request ID): [^,;)]+", r"\1: <id>", text)
    text = re.sub(r"RequestToken: [0-9a-f-]+", "RequestToken: <token>", text)
    text = re.sub(r"SDK Attempt Count: \d+", "SDK Attempt Count: <n>", text)
    text = text.replace(account, "<account>")
    for name in sorted(names, key=len, reverse=True):
        text = text.replace(name, "<name>")
    return text


def handler_reason(reason, account, *names):
    """``(masked message, HandlerErrorCode)`` of a registry-handler reason; compare with ==."""
    m = _HANDLER_REASON.match(reason or "")
    assert m is not None, f"not a resource-handler failure reason: {reason!r}"
    return masked(m["message"], account, *names), m["code"]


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

#: The Listener handler's refusal of a template that supplies the read-only ListenerArn.
_REFUSED = ("Error: resource template can't contain listener ARN.", "InvalidRequest")
_LISTENER_GONE = ("ListenerNotFound", "One or more listeners not found")


def _network(tag_value: str) -> dict:
    """An RFC 1918 VPC with two subnets in two zones, a security group and an internal ALB."""
    t = [{"Key": "sim2real", "Value": tag_value}]
    zone = lambda i: {"Fn::Select": [i, {"Fn::GetAZs": ""}]}  # noqa: E731
    return {
        "Net": {"Type": "AWS::EC2::VPC", "Properties": {"CidrBlock": "10.73.0.0/16", "Tags": t}},
        "NetA": {"Type": "AWS::EC2::Subnet", "Properties": {
            "VpcId": {"Ref": "Net"}, "CidrBlock": "10.73.10.0/24", "AvailabilityZone": zone(0),
            "Tags": t}},
        "NetB": {"Type": "AWS::EC2::Subnet", "Properties": {
            "VpcId": {"Ref": "Net"}, "CidrBlock": "10.73.20.0/24", "AvailabilityZone": zone(1),
            "Tags": t}},
        "Guard": {"Type": "AWS::EC2::SecurityGroup", "Properties": {
            "GroupDescription": "sim2real internal balancer, no ingress", "VpcId": {"Ref": "Net"},
            "Tags": t}},
        "Balancer": {"Type": "AWS::ElasticLoadBalancingV2::LoadBalancer", "Properties": {
            "Type": "application", "Scheme": "internal",
            "Subnets": [{"Ref": "NetA"}, {"Ref": "NetB"}], "SecurityGroups": [{"Ref": "Guard"}],
            "Tags": t}},
    }


def _listener(port: int, body: str, listener_arn=None) -> dict:
    props = {
        "LoadBalancerArn": {"Ref": "Balancer"}, "Port": port, "Protocol": "HTTP",
        "DefaultActions": [{"Type": "fixed-response", "FixedResponseConfig": {
            "StatusCode": "200", "ContentType": "text/plain", "MessageBody": body}}],
    }
    if listener_arn is not None:
        props["ListenerArn"] = listener_arn
    return {"Type": "AWS::ElasticLoadBalancingV2::Listener", "Properties": props}


def _template(tag_value: str, second=None) -> str:
    """The balancer and its port-80 listener; ``second`` adds a port-8080 listener resource."""
    resources = _network(tag_value)
    resources["Front"] = _listener(80, "front")
    outputs = {"BalancerRef": {"Value": {"Ref": "Balancer"}},
               "FrontRef": {"Value": {"Ref": "Front"}},
               "FrontArn": {"Value": {"Fn::GetAtt": ["Front", "ListenerArn"]}}}
    if second is not None:
        resources["Side"] = second
        outputs["SideArn"] = {"Value": {"Fn::GetAtt": ["Side", "ListenerArn"]}}
    return json.dumps({"AWSTemplateFormatVersion": "2010-09-09", "Resources": resources,
                       "Outputs": outputs})


def _listed(elbv2, balancer_arn: str) -> dict:
    """{ListenerArn: Port} for every listener DescribeListeners lists on the balancer."""
    return {x["ListenerArn"]: x["Port"] for x in paginate(
        elbv2, "describe_listeners", "Listeners", LoadBalancerArn=balancer_arn)}


@tags("axis:rejection", "cap:c3", "concern:deploy", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A Listener whose template sets the read-only ListenerArn is refused by its handler.

    The stack rolls back with the balancer's listeners unchanged and the named ARN absent; the
    same listener without ListenerArn then deploys, and Fn::GetAtt ListenerArn is the listed ARN.
    """
    cf = ctx.client("cloudformation")
    elbv2 = ctx.client("elbv2")
    stack = ctx.unique_name("sim2real-xsvc-lsnarn-")

    stack_id = create_stack(ctx, cf, stack, _template(stack))
    status = wait_stack(cf, stack_id, timeout_s=900.0)
    assert status == "CREATE_COMPLETE", (
        f"stack ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    out = stack_outputs(cf, stack_id)
    balancer = out["BalancerRef"]
    listed = until(lambda: _listed(elbv2, balancer), bool)
    assert listed == {out["FrontRef"]: 80}, f"balancer listeners {listed!r}, Ref {out['FrontRef']!r}"
    assert out["FrontArn"] == out["FrontRef"], (
        f"Fn::GetAtt ListenerArn {out['FrontArn']!r} differs from Ref {out['FrontRef']!r}"
    )

    # A listener ARN on this balancer's own path that ELB never minted.
    balancer_path = balancer.split(":loadbalancer/", 1)[1]
    claimed = (f"{balancer.split(':loadbalancer/', 1)[0]}:listener/{balancer_path}/"
               "0123456789abcdef")
    cf.update_stack(StackName=stack_id,
                    TemplateBody=_template(stack, _listener(8080, "side", claimed)))
    status = wait_stack(cf, stack_id, timeout_s=900.0)
    assert status == "UPDATE_ROLLBACK_COMPLETE", f"update setting ListenerArn ended {status!r}"
    reason = failed_reason(stack_events(cf, stack_id), "Side")
    got = handler_reason(reason, ctx.account, stack)
    assert got == _REFUSED, f"handler reason {got!r}, expected {_REFUSED!r}"
    after = _listed(elbv2, balancer)
    assert after == listed, f"after the refused listener the balancer lists {after!r}"
    expect_error(lambda: elbv2.describe_listeners(ListenerArns=[claimed]), *_LISTENER_GONE)

    # The same listener without the read-only property deploys on the same balancer.
    cf.update_stack(StackName=stack_id, TemplateBody=_template(stack, _listener(8080, "side")))
    status = wait_stack(cf, stack_id, timeout_s=900.0)
    assert status == "UPDATE_COMPLETE", f"update without ListenerArn ended {status!r}"
    side_arn = stack_outputs(cf, stack_id)["SideArn"]
    listed = until(lambda: _listed(elbv2, balancer), lambda x: len(x) == 2)
    assert listed == {out["FrontRef"]: 80, side_arn: 8080}, (
        f"balancer listeners {listed!r}, Fn::GetAtt of the new listener {side_arn!r}"
    )
    assert side_arn != claimed, "the deployed listener carries the ARN the template claimed"

    delete_stack(cf, stack_id)
    expect_error(lambda: elbv2.describe_listeners(ListenerArns=[side_arn]), *_LISTENER_GONE)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
