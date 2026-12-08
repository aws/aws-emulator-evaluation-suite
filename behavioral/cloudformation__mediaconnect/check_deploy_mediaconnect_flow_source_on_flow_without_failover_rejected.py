"""deploy-mediaconnect-flow-source-on-flow-without-failover-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-mediaconnect-flow-source-on-flow-without-failover-rejected"
GROUP = "deploy"
SERVICES = ["cloudformation", "mediaconnect"]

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

_PRIMARY = "sim2real-first-feed"
_SECOND_CIDR = "198.51.100.0/24"
_REJECTED = (
    "Validation failed:\nThis flow has two sources. You must remove one of the sources before you "
    "can disable source failover. (Service: MediaConnect, Status Code: 400, Request ID: <id>) "
    "(SDK Attempt Count: <n>)",
    "InvalidRequest",
)


def _template(flow_name, second_name, failover_state):
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "Flow": {"Type": "AWS::MediaConnect::Flow", "Properties": {
                "Name": flow_name,
                "Source": {"Name": _PRIMARY, "Description": "first feed", "Protocol": "rtp",
                           "IngestPort": 5004, "WhitelistCidr": "203.0.113.0/24"},
                "SourceFailoverConfig": {"State": failover_state, "FailoverMode": "FAILOVER"},
            }},
            "Second": {"Type": "AWS::MediaConnect::FlowSource", "Properties": {
                "FlowArn": {"Ref": "Flow"},
                "Name": second_name,
                "Description": "second feed",
                "Protocol": "rtp",
                "IngestPort": 5008,
                "WhitelistCidr": _SECOND_CIDR,
                "Tags": [{"Key": "sim2real-source", "Value": second_name}],
            }},
        },
    })


def _source_names(mc, flow_arn):
    return sorted(s["Name"] for s in mc.describe_flow(FlowArn=flow_arn)["Flow"]["Sources"])


def _flow_state(mc, flow_arn):
    """``(Status, sorted source names)`` of the flow from one DescribeFlow."""
    flow = mc.describe_flow(FlowArn=flow_arn)["Flow"]
    return flow.get("Status"), sorted(s["Name"] for s in flow["Sources"])


def _flow_arn(cf, stack_id):
    """The physical id CloudFormation recorded for the stack's Flow."""
    return cf.describe_stack_resource(
        StackName=stack_id, LogicalResourceId="Flow")["StackResourceDetail"]["PhysicalResourceId"]


@tags("axis:rejection", "cap:c1", "concern:deploy", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A FlowSource on a flow whose source failover is DISABLED is refused, and the flow keeps one source.

    The same template with failover ENABLED deploys and the flow carries both sources.
    """
    cf = ctx.client("cloudformation")
    mc = ctx.client("mediaconnect")
    good_flow = ctx.unique_name("sim2real-cfnmc-fo-on-")
    bad_flow = ctx.unique_name("sim2real-cfnmc-fo-off-")
    good_src = ctx.unique_name("sim2real-second-on-")
    bad_src = ctx.unique_name("sim2real-second-off-")

    # Positive control: the identical template with only the failover state valid.
    good_id = create_stack(ctx, cf, ctx.unique_name("sim2real-cfnmc-fo-good-"),
                           _template(good_flow, good_src, "ENABLED"))
    status = wait_stack(cf, good_id)
    assert status == "CREATE_COMPLETE", (
        f"control stack ended {status!r}: {decisive_rows(stack_events(cf, good_id))!r}"
    )
    good_arn = _flow_arn(cf, good_id)
    names = until(lambda: _source_names(mc, good_arn), lambda n: len(n) == 2)
    assert names == sorted([_PRIMARY, good_src]), f"control flow sources {names!r}"

    # The broken twin keeps its flow (no rollback) so the refusal's effect is read on it.
    bad_id = create_stack(ctx, cf, ctx.unique_name("sim2real-cfnmc-fo-bad-"),
                          _template(bad_flow, bad_src, "DISABLED"), DisableRollback=True)
    status = wait_stack(cf, bad_id)
    assert status == "CREATE_FAILED", f"failover-disabled stack ended {status!r}"
    reason = failed_reason(stack_events(cf, bad_id), "Second")
    got = handler_reason(reason, ctx.account, bad_flow, bad_src)
    assert got == _REJECTED, f"FlowSource refusal {got!r}, expected {_REJECTED!r}"

    # Read the sources only once the flow is settled, so no add can still be in flight.
    bad_arn = _flow_arn(cf, bad_id)
    _, names = until(lambda: _flow_state(mc, bad_arn), lambda r: r[0] == "STANDBY")
    assert names == [_PRIMARY], f"the refused source reached the flow: {names!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
