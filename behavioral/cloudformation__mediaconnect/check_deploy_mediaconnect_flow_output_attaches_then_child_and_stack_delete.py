"""deploy-mediaconnect-flow-output-attaches-then-child-and-stack-delete."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-mediaconnect-flow-output-attaches-then-child-and-stack-delete"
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



def decisive_rows(events, *logical_ids):
    """``(logical id, status)`` of each non-IN_PROGRESS row, oldest first (subsequence asserts)."""
    return [
        (e["LogicalResourceId"], e["ResourceStatus"]) for e in events
        if not e["ResourceStatus"].endswith("_IN_PROGRESS")
        and (not logical_ids or e["LogicalResourceId"] in logical_ids)
    ]


# ---- Check-specific: the template, then run(). ----

_SEND_TO = "198.51.100.20"
_INGEST_CIDR = "203.0.113.0/24"


def _template(flow_name, output_name, note, port, with_output=True):
    resources = {"Flow": {"Type": "AWS::MediaConnect::Flow", "Properties": {
        "Name": flow_name,
        "Source": {"Name": "sim2real-contribution", "Description": "contribution feed",
                   "Protocol": "rtp", "IngestPort": 5004, "WhitelistCidr": _INGEST_CIDR},
    }}}
    outputs = {"FlowRef": {"Value": {"Ref": "Flow"}}}
    if with_output:
        resources["Egress"] = {"Type": "AWS::MediaConnect::FlowOutput", "Properties": {
            "FlowArn": {"Ref": "Flow"},
            "Name": output_name,
            "Description": note,
            "Protocol": "rtp",
            "Destination": _SEND_TO,
            "Port": port,
            "Tags": [{"Key": "sim2real-output", "Value": output_name}],
        }}
        outputs |= {
            "OutputRef": {"Value": {"Ref": "Egress"}},
            "OutputArn": {"Value": {"Fn::GetAtt": ["Egress", "OutputArn"]}},
        }
    return json.dumps({"AWSTemplateFormatVersion": "2010-09-09",
                       "Resources": resources, "Outputs": outputs})


def _outputs(mc, flow_arn):
    """The flow's outputs as {name: output}, read through DescribeFlow."""
    return {o["Name"]: o for o in mc.describe_flow(FlowArn=flow_arn)["Flow"]["Outputs"]}


def _view(output):
    return {k: output.get(k) for k in ("Name", "Description", "Destination", "Port", "OutputArn")} | {
        "Protocol": output.get("Transport", {}).get("Protocol")}


def _refusal(fn, masks):
    """``(code, message)`` of the ClientError ``fn()`` raises, each ``masks`` key replaced."""
    try:
        result = fn()
    except ClientError as exc:
        message = exc.response["Error"].get("Message", "")
        for raw, label in masks.items():
            message = message.replace(raw, label)
        return exc.response["Error"].get("Code"), message
    raise AssertionError(f"expected a refusal but the call succeeded: {result!r}")


@tags("axis:happy-path", "cap:c1", "concern:deploy", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A CloudFormation FlowOutput attaches to its flow with the destination MediaConnect reads back.

    Ref and GetAtt match DescribeFlow; a port update edits the same output, dropping the resource
    removes it from the still-live flow, and deleting the stack leaves the flow not found.
    """
    cf = ctx.client("cloudformation")
    mc = ctx.client("mediaconnect")
    stack = ctx.unique_name("sim2real-cfnmc-fout-")
    flow_name = ctx.unique_name("sim2real-cfnmc-fout-f-")
    egress = ctx.unique_name("sim2real-playout-")

    stack_id = create_stack(ctx, cf, stack, _template(flow_name, egress, "playout leg", 5010))
    status = wait_stack(cf, stack_id)
    assert status == "CREATE_COMPLETE", (
        f"stack ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    out = stack_outputs(cf, stack_id)
    flow_arn = out["FlowRef"]
    partition = stack_id.split(":")[1]
    flow_shape = re.compile(
        rf"arn:{partition}:mediaconnect:{ctx.region}:{ctx.account}:flow:[A-Za-z0-9-]+:"
        + re.escape(flow_name)
    )
    assert flow_shape.fullmatch(flow_arn), f"flow Ref is not a flow ARN: {flow_arn!r}"
    output_shape = re.compile(
        rf"arn:{partition}:mediaconnect:{ctx.region}:{ctx.account}:output:[A-Za-z0-9-]+:"
        + re.escape(egress)
    )
    assert output_shape.fullmatch(out["OutputRef"]), f"Ref is not an output ARN: {out['OutputRef']!r}"
    assert out["OutputArn"] == out["OutputRef"], f"GetAtt OutputArn {out['OutputArn']!r} != Ref"

    listed = until(
        lambda: [f["Name"] for f in paginate(mc, "list_flows", "Flows") if f["FlowArn"] == flow_arn],
        bool,
    )
    assert listed == [flow_name], f"ListFlows rows for the stack's flow: {listed!r}"

    # The Ref is matched against the output DescribeFlow names, not read by the Ref itself.
    outs = until(lambda: _outputs(mc, flow_arn), lambda o: egress in o)
    assert sorted(outs) == [egress], f"flow outputs {sorted(outs)!r}"
    want = {"Name": egress, "Description": "playout leg", "Destination": _SEND_TO, "Port": 5010,
            "OutputArn": out["OutputRef"], "Protocol": "rtp"}
    got = _view(outs[egress])
    assert got == want, f"attached output reads {got!r}, expected {want!r}"
    out_tags = mc.list_tags_for_resource(ResourceArn=out["OutputRef"])["Tags"]
    own = {k: v for k, v in out_tags.items() if not k.startswith("aws:")}
    assert own == {"sim2real": stack, "sim2real-output": egress}, f"output tags {out_tags!r}"

    # An in-place port and description update keeps the same output ARN.
    cf.update_stack(StackName=stack_id,
                    TemplateBody=_template(flow_name, egress, "playout leg moved", 5012))
    status = wait_stack(cf, stack_id)
    assert status == "UPDATE_COMPLETE", f"port update ended {status!r}"
    edited = until(lambda: _view(_outputs(mc, flow_arn)[egress]), lambda v: v["Port"] == 5012)
    assert edited == want | {"Port": 5012, "Description": "playout leg moved"}, (
        f"updated output reads {edited!r}"
    )
    assert stack_outputs(cf, stack_id)["OutputRef"] == out["OutputRef"], "the update replaced it"

    # Child before parent: dropping the resource removes the output while the flow still answers.
    cf.update_stack(StackName=stack_id, TemplateBody=_template(
        flow_name, egress, "playout leg moved", 5012, with_output=False))
    status = wait_stack(cf, stack_id)
    assert status == "UPDATE_COMPLETE", f"output-removing update ended {status!r}"
    left = until(lambda: _outputs(mc, flow_arn), lambda o: egress not in o)
    assert left == {}, f"after dropping the FlowOutput the flow has outputs {sorted(left)!r}"
    got = _refusal(lambda: mc.update_flow_output(
        FlowArn=flow_arn, OutputArn=out["OutputRef"], Description="revived"),
        {out["OutputRef"]: "<output-arn>", flow_arn: "<flow-arn>"})
    assert got == ("NotFoundException", "Not found: <output-arn>"), f"dead output update {got!r}"

    delete_stack(cf, stack_id)
    until_raises(lambda: mc.describe_flow(FlowArn=flow_arn))
    got = _refusal(lambda: mc.describe_flow(FlowArn=flow_arn), {flow_arn: "<flow-arn>"})
    assert got == ("NotFoundException", "Not found: <flow-arn>"), f"deleted flow reads {got!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
