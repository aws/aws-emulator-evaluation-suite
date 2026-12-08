"""deploy-mediaconnect-flow-media-stream-round-trip-then-child-and-stack-delete."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-mediaconnect-flow-media-stream-round-trip-then-child-and-stack-delete"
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

_STREAM_ID = 7
_CLOCK_RATE = 96000
_ATTRIBUTES = {"Fmtp": {"ChannelOrder": "SMPTE2110.(M)"}, "Lang": "spa"}


def _template(flow_name, stream_name, description, with_stream=True):
    """A STANDBY RTP flow and, optionally, one audio media stream attached to it."""
    resources = {
        "Flow": {
            "Type": "AWS::MediaConnect::Flow",
            "Properties": {
                "Name": flow_name,
                "Source": {
                    "Name": "contribution",
                    "Protocol": "rtp",
                    "WhitelistCidr": "198.51.100.0/24",
                },
            },
        },
    }
    outputs = {"FlowRef": {"Value": {"Ref": "Flow"}}}
    if with_stream:
        resources["Stream"] = {
            "Type": "AWS::MediaConnect::FlowMediaStream",
            "Properties": {
                "FlowArn": {"Ref": "Flow"},
                "MediaStreamName": stream_name,
                "MediaStreamId": _STREAM_ID,
                "MediaStreamType": "audio",
                "ClockRate": _CLOCK_RATE,
                "Description": description,
                "Attributes": _ATTRIBUTES,
            },
        }
        outputs["StreamRef"] = {"Value": {"Ref": "Stream"}}
        outputs["StreamArn"] = {"Value": {"Fn::GetAtt": ["Stream", "Arn"]}}
    return json.dumps({"Resources": resources, "Outputs": outputs})


def _failures(cf, stack_id):
    """``(logical id, reason)`` of every failed resource event of the stack."""
    return [(e["LogicalResourceId"], e.get("ResourceStatusReason")) for e in stack_events(cf, stack_id)
            if e.get("ResourceStatusReason")]


def _streams(mc, flow_arn):
    """The flow's media streams keyed by name, as DescribeFlow reports them."""
    flow = mc.describe_flow(FlowArn=flow_arn)["Flow"]
    return {s["MediaStreamName"]: s for s in flow.get("MediaStreams", [])}


@tags("axis:happy-path", "cap:c2", "concern:deploy", "plane:control")
def run(ctx) -> None:
    """A stack's FlowMediaStream appears on its flow in DescribeFlow with the templated values.

    An update dropping it removes it from the same flow, and the stack delete removes the flow.
    Reference: https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-mediaconnect-flowmediastream.html
    """
    cf = ctx.client("cloudformation")
    mc = ctx.client("mediaconnect")
    stack = ctx.unique_name("sim2real-xsvc-cfnmcms-")
    flow_name = ctx.unique_name("sim2real-xsvc-msflow-")
    stream_name = ctx.unique_name("sim2real-ms-")

    stack_id = create_stack(ctx, cf, stack, _template(flow_name, stream_name, "commentary feed"))
    status = wait_stack(cf, stack_id)
    assert status == "CREATE_COMPLETE", f"stack ended {status!r}: {_failures(cf, stack_id)!r}"
    out = stack_outputs(cf, stack_id)
    flow_arn = out["FlowRef"]

    listed = until(
        lambda: [f["FlowArn"] for f in paginate(mc, "list_flows", "Flows") if f["Name"] == flow_name],
        lambda arns: len(arns) == 1,
    )
    assert listed == [flow_arn], f"ListFlows has {listed!r} for flow Ref {flow_arn!r}"

    # The media stream's ARN is the flow's ARN with /mediaStream/<name> appended.
    want_arn = f"{flow_arn}/mediaStream/{stream_name}"
    assert (out["StreamRef"], out["StreamArn"]) == (want_arn, want_arn), (
        f"stream Ref {out['StreamRef']!r}, GetAtt Arn {out['StreamArn']!r}, expected {want_arn!r}"
    )
    streams = _streams(mc, flow_arn)
    assert sorted(streams) == [stream_name], f"flow media streams {sorted(streams)!r}"
    got = streams[stream_name]
    seen = {k: got.get(k) for k in ("MediaStreamId", "MediaStreamType", "ClockRate", "Description")}
    assert seen == {
        "MediaStreamId": _STREAM_ID,
        "MediaStreamType": "audio",
        "ClockRate": _CLOCK_RATE,
        "Description": "commentary feed",
    }, f"DescribeFlow media stream reads {seen!r}"
    attrs = got.get("Attributes", {})
    pair = (attrs.get("Fmtp", {}).get("ChannelOrder"), attrs.get("Lang"))
    assert pair == ("SMPTE2110.(M)", "spa"), f"DescribeFlow media stream attributes {attrs!r}"

    # An in-place update of the description reaches the same stream on the same flow.
    cf.update_stack(StackName=stack_id, TemplateBody=_template(flow_name, stream_name, "backup feed"))
    status = wait_stack(cf, stack_id)
    assert status == "UPDATE_COMPLETE", f"description update ended {status!r}"
    assert stack_outputs(cf, stack_id)["FlowRef"] == flow_arn, "the flow was replaced by the update"
    desc = until(lambda: _streams(mc, flow_arn).get(stream_name, {}).get("Description"),
                 lambda d: d == "backup feed")
    assert desc == "backup feed", f"updated stream description {desc!r}"

    # Child before parent: dropping the stream removes it while the flow still answers.
    cf.update_stack(StackName=stack_id, TemplateBody=_template(flow_name, stream_name, "", False))
    status = wait_stack(cf, stack_id)
    assert status == "UPDATE_COMPLETE", f"stream-removing update ended {status!r}"
    left = until(lambda: sorted(_streams(mc, flow_arn)), lambda names: names == [])
    assert left == [], f"flow still lists media streams {left!r}"
    stream_gone = ("NotFoundException", f"Not found: {stream_name}")
    expect_error(
        lambda: mc.update_flow_media_stream(
            FlowArn=flow_arn, MediaStreamName=stream_name, Description="after removal"
        ),
        *stream_gone,
    )

    delete_stack(cf, stack_id)
    until_raises(lambda: mc.describe_flow(FlowArn=flow_arn))
    flow_gone = ("NotFoundException", f"Not found: {flow_arn}")
    expect_error(lambda: mc.describe_flow(FlowArn=flow_arn), *flow_gone)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
