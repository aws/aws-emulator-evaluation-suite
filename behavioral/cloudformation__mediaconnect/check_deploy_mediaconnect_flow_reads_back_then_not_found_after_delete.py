"""deploy-mediaconnect-flow-reads-back-then-not-found-after-delete."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-mediaconnect-flow-reads-back-then-not-found-after-delete"
GROUP = "deploy"
SERVICES = ["cloudformation", "mediaconnect"]

# ---- CloudFormation helpers ----

_TERMINAL = frozenset({
    "CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED",
    "DELETE_COMPLETE", "DELETE_FAILED", "UPDATE_COMPLETE", "UPDATE_ROLLBACK_COMPLETE",
    "UPDATE_FAILED", "UPDATE_ROLLBACK_FAILED", "IMPORT_COMPLETE", "IMPORT_ROLLBACK_COMPLETE",
    "IMPORT_ROLLBACK_FAILED",
})
_DELETE_BUDGET_S = 600.0  # per stack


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


def expect_error(fn, code, message, undo=None, mask=None):
    """Assert ``fn()`` raises exactly ``(code, message)``.

    ``mask`` maps each run-specific value to the placeholder ``message`` carries in its place.
    On an unexpected success ``undo(result)`` registers the cleanup before the failure is raised.
    """
    try:
        result = fn()
    except ClientError as exc:
        text = exc.response["Error"].get("Message") or ""
        for value, token in (mask or {}).items():
            text = text.replace(value, token)
        got = (exc.response["Error"].get("Code"), text)
        assert got == (code, message), f"expected {(code, message)!r}, got {got!r}"
        return
    if undo is not None:
        undo(result)
    raise AssertionError(f"expected {code} but the call succeeded: {result!r}")


# ---- Check-specific: the template, then run(). ----

_SOURCE_NAME = "sim2real-ingest"
_ALLOW_CIDR = "203.0.113.0/24"
_INGEST_PORT = 5004
# The model's flow Status values a flow rests in: neither a transition nor ERROR.
_SETTLED = frozenset({"STANDBY", "ACTIVE"})
_IN_TRANSITION = frozenset({"UPDATING", "DELETING", "STARTING", "STOPPING"})


def _template(flow_name, note):
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {"Flow": {"Type": "AWS::MediaConnect::Flow", "Properties": {
            "Name": flow_name,
            "Source": {
                "Name": _SOURCE_NAME,
                "Description": note,
                "Protocol": "rtp",
                "IngestPort": _INGEST_PORT,
                "WhitelistCidr": _ALLOW_CIDR,
            },
            "Tags": [{"Key": "sim2real-flow", "Value": flow_name}],
        }}},
        "Outputs": {
            "FlowRef": {"Value": {"Ref": "Flow"}},
            "FlowArn": {"Value": {"Fn::GetAtt": ["Flow", "FlowArn"]}},
            "FlowAz": {"Value": {"Fn::GetAtt": ["Flow", "FlowAvailabilityZone"]}},
            "SourceArn": {"Value": {"Fn::GetAtt": ["Flow", "Source.SourceArn"]}},
            "IngestIp": {"Value": {"Fn::GetAtt": ["Flow", "Source.IngestIp"]}},
        },
    })


def _source_view(source):
    return {k: source.get(k) for k in (
        "Name", "Description", "IngestPort", "WhitelistCidr", "SourceArn", "IngestIp")} | {
        "Protocol": source.get("Transport", {}).get("Protocol")}


@tags("axis:happy-path", "cap:c1", "concern:deploy", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A CloudFormation MediaConnect flow reads back through MediaConnect with its source and tags.

    Ref, FlowArn and the source GetAtts match DescribeFlow; an in-place update changes the same
    flow, and deleting the stack leaves the flow not found.
    """
    cf = ctx.client("cloudformation")
    mc = ctx.client("mediaconnect")
    stack = ctx.unique_name("sim2real-cfnmc-flow-")
    flow_name = ctx.unique_name("sim2real-cfnmc-f-")

    stack_id = create_stack(ctx, cf, stack, _template(flow_name, "first ingest"))
    status = wait_stack(cf, stack_id)
    assert status == "CREATE_COMPLETE", (
        f"stack ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    out = stack_outputs(cf, stack_id)
    partition = stack_id.split(":")[1]
    arn_shape = re.compile(
        rf"arn:{partition}:mediaconnect:{ctx.region}:{ctx.account}:flow:[A-Za-z0-9-]+:"
        + re.escape(flow_name)
    )
    assert arn_shape.fullmatch(out["FlowRef"]), f"Ref is not this flow's ARN: {out['FlowRef']!r}"
    assert out["FlowArn"] == out["FlowRef"], f"GetAtt FlowArn {out['FlowArn']!r} != Ref"

    # Ref against an independent paginated list, polled until the flow is listed.
    listed = until(
        lambda: [f for f in paginate(mc, "list_flows", "Flows") if f["FlowArn"] == out["FlowRef"]],
        bool,
    )
    assert [f["Name"] for f in listed] == [flow_name], f"ListFlows rows {listed!r}"

    flow = mc.describe_flow(FlowArn=out["FlowRef"])["Flow"]
    assert (flow["FlowArn"], flow["Name"]) == (out["FlowRef"], flow_name), (
        f"DescribeFlow names {flow['FlowArn']!r} / {flow['Name']!r}"
    )
    assert flow["AvailabilityZone"] == out["FlowAz"], (
        f"flow AZ {flow['AvailabilityZone']!r} != GetAtt FlowAvailabilityZone {out['FlowAz']!r}"
    )
    want = {"Name": _SOURCE_NAME, "Description": "first ingest", "IngestPort": _INGEST_PORT,
            "WhitelistCidr": _ALLOW_CIDR, "SourceArn": out["SourceArn"],
            "IngestIp": out["IngestIp"], "Protocol": "rtp"}
    got = _source_view(flow["Source"])
    assert got == want, f"flow source {got!r}, expected {want!r}"
    status_now = until(lambda: mc.describe_flow(FlowArn=out["FlowRef"])["Flow"]["Status"],
                       lambda s: s not in _IN_TRANSITION)
    assert status_now in _SETTLED, f"a new flow rests in {status_now!r}, not one of {_SETTLED!r}"
    again = mc.describe_flow(FlowArn=out["FlowRef"])["Flow"]["Status"]
    assert again == status_now, f"a resting flow moved from {status_now!r} to {again!r}"
    flow_tags = mc.list_tags_for_resource(ResourceArn=out["FlowRef"])["Tags"]
    own_tags = {k: v for k, v in flow_tags.items() if not k.startswith("aws:")}
    assert own_tags == {"sim2real": stack, "sim2real-flow": flow_name}, f"flow tags {flow_tags!r}"

    # An in-place source update: the same flow and source ARN carry the new description.
    cf.update_stack(StackName=stack_id, TemplateBody=_template(flow_name, "second ingest"))
    status = wait_stack(cf, stack_id)
    assert status == "UPDATE_COMPLETE", f"description update ended {status!r}"
    after = mc.describe_flow(FlowArn=out["FlowRef"])["Flow"]
    got = _source_view(after["Source"])
    assert got == want | {"Description": "second ingest"}, f"updated source {got!r}"
    assert stack_outputs(cf, stack_id)["FlowRef"] == out["FlowRef"], "the update replaced the flow"

    delete_stack(cf, stack_id)
    until_raises(lambda: mc.describe_flow(FlowArn=out["FlowRef"]))
    # The message names the deleted flow's ARN; it is masked so no run-specific value is compared.
    arn_masked = {out["FlowRef"]: "<flow-arn>"}
    gone = ("NotFoundException", "Not found: <flow-arn>")
    expect_error(lambda: mc.describe_flow(FlowArn=out["FlowRef"]), *gone, mask=arn_masked)
    expect_error(lambda: mc.start_flow(FlowArn=out["FlowRef"]), *gone, mask=arn_masked)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
