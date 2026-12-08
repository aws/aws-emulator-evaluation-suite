"""deploy-mediaconnect-router-output-reads-back-then-not-found-after-delete."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-mediaconnect-router-output-reads-back-then-not-found-after-delete"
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

# The model's RouterOutputType values, and the RouterOutputState values an output rests in.
_OUTPUT_TYPES = frozenset({"STANDARD", "MEDIACONNECT_FLOW", "MEDIALIVE_INPUT", "SOURCE_ENDPOINT"})
_SETTLED = frozenset({"STANDBY", "ACTIVE"})
_IN_TRANSITION = frozenset({"CREATING", "STARTING", "STOPPING", "DELETING", "UPDATING",
                            "RECOVERING", "MIGRATING"})
_DEST = {"DestinationAddress": "198.51.100.20", "DestinationPort": 5006,
         "ForwardErrorCorrection": "DISABLED"}


def _template(ni_name, output_name, bitrate):
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "Nic": {"Type": "AWS::MediaConnect::RouterNetworkInterface", "Properties": {
                "Name": ni_name,
                "Configuration": {"Public": {"AllowRules": [{"Cidr": "203.0.113.0/24"}]}},
            }},
            "Output": {"Type": "AWS::MediaConnect::RouterOutput", "Properties": {
                "Name": output_name,
                "Configuration": {"Standard": {
                    "NetworkInterfaceArn": {"Ref": "Nic"},
                    "Protocol": "RTP",
                    "ProtocolConfiguration": {"Rtp": dict(_DEST)},
                }},
                "MaximumBitrate": bitrate,
                "RoutingScope": "REGIONAL",
                "Tier": "OUTPUT_20",
                "Tags": [{"Key": "sim2real-output", "Value": output_name}],
            }},
        },
        "Outputs": {
            "NicRef": {"Value": {"Ref": "Nic"}},
            "OutputRef": {"Value": {"Ref": "Output"}},
            "OutputArn": {"Value": {"Fn::GetAtt": ["Output", "Arn"]}},
            "OutputId": {"Value": {"Fn::GetAtt": ["Output", "Id"]}},
            "OutputType": {"Value": {"Fn::GetAtt": ["Output", "OutputType"]}},
        },
    })


def _view(output):
    return {
        "Name": output["Name"], "MaximumBitrate": output["MaximumBitrate"],
        "RoutingScope": output["RoutingScope"], "Tier": output["Tier"],
        "OutputType": output["OutputType"], "Configuration": output["Configuration"],
    }


@tags("axis:happy-path", "cap:c1", "concern:deploy", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A CloudFormation MediaConnect router output reads back through GetRouterOutput, in place.

    Ref, Arn, Id and OutputType match the router; it counts on its network interface, an update
    changes the same output's bitrate, and deleting the stack leaves both not found.
    """
    cf = ctx.client("cloudformation")
    mc = ctx.client("mediaconnect")
    stack = ctx.unique_name("sim2real-cfnmc-rout-")
    ni_name = ctx.unique_name("sim2real-cfnmc-rni-")
    output_name = ctx.unique_name("sim2real-cfnmc-ro-")

    stack_id = create_stack(ctx, cf, stack, _template(ni_name, output_name, 10_000_000))
    status = wait_stack(cf, stack_id, timeout_s=420.0)
    assert status == "CREATE_COMPLETE", (
        f"stack ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    out = stack_outputs(cf, stack_id)
    partition = stack_id.split(":")[1]
    arn = f"arn:{partition}:mediaconnect:{ctx.region}:{ctx.account}:routerOutput:{out['OutputId']}"
    assert (out["OutputRef"], out["OutputArn"]) == (arn, arn), (
        f"Ref {out['OutputRef']!r}, GetAtt Arn {out['OutputArn']!r}, expected {arn!r}"
    )

    # Ref against an independent paginated list, polled until the output is listed.
    listed = until(lambda: [o for o in paginate(mc, "list_router_outputs", "RouterOutputs")
                            if o["Arn"] == arn], bool)
    assert [(o["Name"], o.get("NetworkInterfaceArn")) for o in listed] == [
        (output_name, out["NicRef"])], f"ListRouterOutputs rows {listed!r}"

    got = mc.get_router_output(Arn=arn)["RouterOutput"]
    want = {"Name": output_name, "MaximumBitrate": 10_000_000, "RoutingScope": "REGIONAL",
            "Tier": "OUTPUT_20", "OutputType": out["OutputType"],
            "Configuration": {"Standard": {"NetworkInterfaceArn": out["NicRef"],
                                           "Protocol": "RTP",
                                           "ProtocolConfiguration": {"Rtp": dict(_DEST)}}}}
    assert _view(got) == want, f"GetRouterOutput {_view(got)!r}, expected {want!r}"
    assert got["Id"] == out["OutputId"], f"Id {got['Id']!r} vs GetAtt {out['OutputId']!r}"
    assert out["OutputType"] in _OUTPUT_TYPES, (
        f"GetAtt OutputType {out['OutputType']!r} is not one of {sorted(_OUTPUT_TYPES)!r}"
    )
    own_tags = {k: v for k, v in got["Tags"].items() if not k.startswith("aws:")}
    assert own_tags == {"sim2real": stack, "sim2real-output": output_name}, f"tags {got['Tags']!r}"
    state = until(lambda: mc.get_router_output(Arn=arn)["RouterOutput"]["State"],
                  lambda s: s not in _IN_TRANSITION, timeout_s=180.0)
    assert state in _SETTLED, f"a new router output rests in {state!r}, not one of {_SETTLED!r}"
    again = mc.get_router_output(Arn=arn)["RouterOutput"]["State"]
    assert again == state, f"a resting router output moved from {state!r} to {again!r}"
    nic = mc.get_router_network_interface(Arn=out["NicRef"])["RouterNetworkInterface"]
    assert (nic["Name"], nic["AssociatedOutputCount"]) == (ni_name, 1), (
        f"network interface {nic['Name']!r} counts {nic['AssociatedOutputCount']!r} outputs"
    )

    cf.update_stack(StackName=stack_id,
                    TemplateBody=_template(ni_name, output_name, 15_000_000))
    status = wait_stack(cf, stack_id, timeout_s=420.0)
    assert status == "UPDATE_COMPLETE", f"bitrate update ended {status!r}"
    after = until(lambda: mc.get_router_output(Arn=arn)["RouterOutput"],
                  lambda o: o["MaximumBitrate"] == 15_000_000)
    want_after = want | {"MaximumBitrate": 15_000_000}
    assert (after["Id"], _view(after)) == (out["OutputId"], want_after), (
        f"updated output {after['Id']!r} {_view(after)!r}"
    )

    delete_stack(cf, stack_id)
    until_raises(lambda: mc.get_router_output(Arn=arn))
    # Each message names the deleted resource's ARN; it is masked so no run-specific value is
    # compared.
    gone = ("NotFoundException", "Not found: <output-arn>")
    expect_error(lambda: mc.get_router_output(Arn=arn), *gone, mask={arn: "<output-arn>"})
    expect_error(lambda: mc.start_router_output(Arn=arn), *gone, mask={arn: "<output-arn>"})
    until_raises(lambda: mc.get_router_network_interface(Arn=out["NicRef"]))
    nic_gone = ("NotFoundException", "Not found: <nic-arn>")
    expect_error(lambda: mc.get_router_network_interface(Arn=out["NicRef"]), *nic_gone,
                 mask={out["NicRef"]: "<nic-arn>"})


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
