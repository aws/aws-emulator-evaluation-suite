"""deploy-lightsail-load-balancer-round-trip-attribute-update-and-delete."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-lightsail-load-balancer-round-trip-attribute-update-and-delete"
GROUP = "deploy"
SERVICES = ["cloudformation", "lightsail"]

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


# ---- Check-specific: the template, then run(). ----

def _lb_template(lb_name, health_path, cookie_seconds):
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {"Balancer": {"Type": "AWS::Lightsail::LoadBalancer", "Properties": {
            "LoadBalancerName": lb_name,
            "InstancePort": 8080,
            "IpAddressType": "ipv4",
            "HealthCheckPath": health_path,
            "SessionStickinessEnabled": True,
            "SessionStickinessLBCookieDurationSeconds": cookie_seconds,
            "Tags": [{"Key": "sim2real-balancer-role", "Value": "frontdoor"}],
        }}},
        "Outputs": {
            "BalancerRef": {"Value": {"Ref": "Balancer"}},
            "BalancerArn": {"Value": {"Fn::GetAtt": ["Balancer", "LoadBalancerArn"]}},
        },
    })


def _lbs_named(lightsail, lb_name):
    return [b for b in paginate(lightsail, "get_load_balancers", "loadBalancers")
            if b["name"] == lb_name]


def _tag_map(lb):
    return {t["key"]: t.get("value", "") for t in lb.get("tags", [])}


def _settings(lb):
    opts = lb.get("configurationOptions", {})
    return (lb["instancePort"], lb["ipAddressType"], lb["healthCheckPath"],
            opts.get("SessionStickinessEnabled"),
            opts.get("SessionStickiness_LB_CookieDurationSeconds"))


@tags("axis:happy-path", "cap:c1", "concern:deploy", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A CloudFormation Lightsail load balancer reads back its port, health path and stickiness.

    An in-place update of the health path and cookie duration reaches the same balancer and keeps
    its tags; after the stack delete reading or updating the balancer answers not found.
    """
    cf = ctx.client("cloudformation")
    lightsail = ctx.client("lightsail")
    stack = ctx.unique_name("sim2real-cfnls-lb-")
    lb_name = ctx.unique_name("sim2real-cfnls-lb-")

    stack_id = create_stack(ctx, cf, stack, _lb_template(lb_name, "/healthz", "3600"))
    status = wait_stack(cf, stack_id, timeout_s=600.0)
    assert status == "CREATE_COMPLETE", (
        f"stack ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    out = stack_outputs(cf, stack_id)
    partition = stack_id.split(":")[1]

    listed = until(lambda: _lbs_named(lightsail, lb_name), bool)
    assert [b["name"] for b in listed] == [out["BalancerRef"]], (
        f"GetLoadBalancers found {[b['name'] for b in listed]!r} for Ref {out['BalancerRef']!r}"
    )
    lb = lightsail.get_load_balancer(loadBalancerName=out["BalancerRef"])["loadBalancer"]
    prefix = f"arn:{partition}:lightsail:{ctx.region}:{ctx.account}:LoadBalancer/"
    assert lb["arn"].startswith(prefix) and out["BalancerArn"] == lb["arn"], (
        f"GetAtt LoadBalancerArn {out['BalancerArn']!r}, GetLoadBalancer arn {lb['arn']!r}, "
        f"expected prefix {prefix!r}"
    )
    assert _settings(lb) == (8080, "ipv4", "/healthz", "true", "3600"), (
        f"GetLoadBalancer reads {_settings(lb)!r}"
    )
    want_tags = {"sim2real": stack, "sim2real-balancer-role": "frontdoor"}
    assert _tag_map(lb) == want_tags, f"balancer tags {_tag_map(lb)!r}, expected {want_tags!r}"

    cf.update_stack(StackName=stack_id, TemplateBody=_lb_template(lb_name, "/ready", "600"))
    status = wait_stack(cf, stack_id, timeout_s=600.0)
    assert status == "UPDATE_COMPLETE", f"attribute update ended {status!r}"
    after = until(lambda: lightsail.get_load_balancer(loadBalancerName=lb_name)["loadBalancer"],
                  lambda b: _settings(b) == (8080, "ipv4", "/ready", "true", "600"))
    assert (after["arn"], after["createdAt"]) == (lb["arn"], lb["createdAt"]), (
        f"the update replaced the balancer: createdAt {after['createdAt']!r} vs {lb['createdAt']!r}"
    )
    assert _tag_map(after) == want_tags, (
        f"after the update the balancer tags {_tag_map(after)!r}, expected {want_tags!r}"
    )

    delete_stack(cf, stack_id)
    until_raises(lambda: lightsail.get_load_balancer(loadBalancerName=lb_name))
    gone = ("NotFoundException", f"The LoadBalancer does not exist: {lb_name}")
    expect_error(lambda: lightsail.get_load_balancer(loadBalancerName=lb_name), *gone)
    remaining = until(lambda: _lbs_named(lightsail, lb_name), lambda r: r == [])
    assert remaining == [], f"GetLoadBalancers still lists the deleted balancer: {remaining!r}"
    # Updating an attribute of the dead name is refused too, not silently accepted.
    expect_error(lambda: lightsail.update_load_balancer_attribute(
        loadBalancerName=lb_name, attributeName="HealthCheckPath", attributeValue="/gone"), *gone)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
