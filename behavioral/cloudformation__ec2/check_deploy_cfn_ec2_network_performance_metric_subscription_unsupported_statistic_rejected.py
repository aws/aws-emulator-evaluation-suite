"""deploy-cfn-ec2-network-performance-metric-subscription-unsupported-statistic-rejected."""
from __future__ import annotations

import json
import re
import time

from behavioral_harness import tags

CHECK = "deploy-cfn-ec2-network-performance-metric-subscription-unsupported-statistic-rejected"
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


def validation_rows(cf, stack_id):
    """Sorted ``(logical id, ValidationName, Status, FailureMode, Reason, Path)`` rows."""
    # ``describe_events`` is CloudFormation's DescribeEvents operation: its OperationEvents carry the
    # early-validation results, which DescribeStackEvents does not.
    return sorted(
        (e.get("LogicalResourceId"), e.get("ValidationName"), e.get("ValidationStatus"),
         e.get("ValidationFailureMode"), e.get("ValidationStatusReason"), e.get("ValidationPath"))
        for e in paginate(cf, "describe_events", "OperationEvents", StackName=stack_id)
        if e.get("EventType") == "VALIDATION_ERROR"
    )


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


# ---- Check-specific: the template, then run(). ----

_BAD_STATISTIC = "p90"
_REFUSED = (
    "Invalid value for Statistic: p90 Valid values are: [p50] "
    "(Service: Ec2, Status Code: 400, Request ID: <id>) (SDK Attempt Count: <n>)",
    "InvalidRequest",
)

_METRIC, _STATISTIC = "aggregate-latency", "p50"


def _template(source, destination, statistic):
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {"Latency": {
            "Type": "AWS::EC2::NetworkPerformanceMetricSubscription",
            "Properties": {"Source": source, "Destination": destination,
                           "Metric": _METRIC, "Statistic": statistic},
        }},
        "Outputs": {"LatencyRef": {"Value": {"Ref": "Latency"}}},
    })


def _other_region(ec2, source):
    """The first enabled Region, by name, that is not ``source``."""
    names = sorted(r["RegionName"] for r in ec2.describe_regions()["Regions"])
    others = [n for n in names if n != source]
    assert others, f"DescribeRegions lists no Region besides {source!r}: {names!r}"
    return others[0]


def _rows(ec2, source, destination):
    """Every subscription row for the pair, across every page."""
    return [
        (s["Source"], s["Destination"], s["Metric"], s["Statistic"], s.get("Period"))
        for s in paginate(ec2, "describe_aws_network_performance_metric_subscriptions",
                          "Subscriptions")
        if (s["Source"], s["Destination"]) == (source, destination)
    ]


def _disable(ec2, row):
    """Unsubscribe one listed row under its own metric and statistic."""
    source, destination, metric, statistic, _ = row
    ec2.disable_aws_network_performance_metric_subscription(
        Source=source, Destination=destination, Metric=metric, Statistic=statistic)


def _enable(ec2, row):
    """Subscribe one listed row again under its own metric and statistic."""
    source, destination, metric, statistic, _ = row
    ec2.enable_aws_network_performance_metric_subscription(
        Source=source, Destination=destination, Metric=metric, Statistic=statistic)


@tags("axis:rejection", "cap:c3", "concern:deploy", "concern:negative-classes", "plane:control",
      "resource:account-singleton:ec2-network-performance-subscription")
def run(ctx) -> None:
    """A CloudFormation latency subscription with an unsupported Statistic fails with EC2's refusal
    and subscribes nothing, while the same template with p50 deploys and is listed.
    """
    cf = ctx.client("cloudformation")
    ec2 = ctx.client("ec2")
    source = ctx.region
    destination = _other_region(ec2, source)

    # Subscriptions are per account and pair: each prior row is taken down and restored afterwards.
    prior = _rows(ec2, source, destination)
    for row in prior:
        ctx.on_cleanup(lambda row=row: _enable(ec2, row))
        _disable(ec2, row)
    if prior:
        until(lambda: _rows(ec2, source, destination), lambda r: r == [])

    bad_stack = ctx.unique_name("sim2real-cfnnpm-bad-")
    bad_id = create_stack(ctx, cf, bad_stack, _template(source, destination, _BAD_STATISTIC))
    status = wait_stack(cf, bad_id)
    assert status == "ROLLBACK_COMPLETE", f"rejected stack ended {status!r}"
    rows = validation_rows(cf, bad_id)
    assert rows == [], f"refused by early validation, not by the handler: {rows!r}"
    reason = failed_reason(stack_events(cf, bad_id), "Latency")
    got = handler_reason(reason, ctx.account, bad_stack)
    assert got == _REFUSED, f"handler reason {got!r}, expected {_REFUSED!r}"
    # Nothing was subscribed for the pair under either statistic.
    absent = _rows(ec2, source, destination)
    assert absent == [], f"the refused stack left {absent!r} subscribed"
    delete_stack(cf, bad_id)

    # Control: the same template with the one supported statistic deploys and is listed.
    good_id = create_stack(ctx, cf, ctx.unique_name("sim2real-cfnnpm-good-"),
                           _template(source, destination, _STATISTIC))
    status = wait_stack(cf, good_id)
    assert status == "CREATE_COMPLETE", (
        f"control stack ended {status!r}: {decisive_rows(stack_events(cf, good_id))!r}"
    )
    want = [(source, destination, _METRIC, _STATISTIC, "five-minutes")]
    listed = until(lambda: _rows(ec2, source, destination), lambda r: r == want)
    assert listed == want, f"EC2 lists {listed!r} for the pair, expected {want!r}"
    delete_stack(cf, good_id)
    after = until(lambda: _rows(ec2, source, destination), lambda r: r == [])
    assert after == [], f"EC2 still lists {after!r} for the pair after the control delete"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
