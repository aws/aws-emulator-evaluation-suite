"""deploy-mediaconnect-router-input-round-trip-then-child-and-stack-delete."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-mediaconnect-router-input-round-trip-then-child-and-stack-delete"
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

_PORT = 6100
_BITRATE = 8_000_000
_NOT_FOUND_CODE = "NotFoundException"


def _template(nif_name, input_name, with_input=True):
    """A public router network interface and, optionally, an RTP router input on it."""
    resources = {
        "Nif": {
            "Type": "AWS::MediaConnect::RouterNetworkInterface",
            "Properties": {
                "Name": nif_name,
                "Configuration": {"Public": {"AllowRules": [{"Cidr": "198.51.100.64/26"}]}},
            },
        },
    }
    outputs = {"NifRef": {"Value": {"Ref": "Nif"}}}
    if with_input:
        resources["Input"] = {
            "Type": "AWS::MediaConnect::RouterInput",
            "Properties": {
                "Name": input_name,
                "Configuration": {
                    "Standard": {
                        "NetworkInterfaceArn": {"Ref": "Nif"},
                        "Protocol": "RTP",
                        "ProtocolConfiguration": {"Rtp": {"Port": _PORT}},
                    },
                },
                "MaximumBitrate": _BITRATE,
                "RoutingScope": "REGIONAL",
                "Tier": "INPUT_20",
                "Tags": [{"Key": "sim2real-role", "Value": "contribution-input"}],
            },
        }
        outputs["InputRef"] = {"Value": {"Ref": "Input"}}
        outputs["InputId"] = {"Value": {"Fn::GetAtt": ["Input", "Id"]}}
        outputs["InputType"] = {"Value": {"Fn::GetAtt": ["Input", "InputType"]}}
    return json.dumps({"Resources": resources, "Outputs": outputs})


@tags("axis:happy-path", "cap:c2", "concern:deploy", "plane:control")
def run(ctx) -> None:
    """A stack's RouterInput reads back through GetRouterInput with the templated configuration,
    bound to the stack's network interface; dropping it deletes it while the interface remains.
    Reference: https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-mediaconnect-routerinput.html
    """
    cf = ctx.client("cloudformation")
    mc = ctx.client("mediaconnect")
    stack = ctx.unique_name("sim2real-xsvc-cfnmcri-")
    nif_name = ctx.unique_name("sim2real-xsvc-rnif-")
    input_name = ctx.unique_name("sim2real-xsvc-rin-")

    stack_id = create_stack(ctx, cf, stack, _template(nif_name, input_name))
    status = wait_stack(cf, stack_id, timeout_s=600.0)
    assert status == "CREATE_COMPLETE", f"stack ended {status!r}"
    out = stack_outputs(cf, stack_id)
    input_arn, nif_arn = out["InputRef"], out["NifRef"]

    listed = until(
        lambda: [r["Arn"] for r in paginate(mc, "list_router_inputs", "RouterInputs")
                 if r["Name"] == input_name],
        lambda arns: len(arns) == 1,
    )
    assert listed == [input_arn], f"ListRouterInputs has {listed!r} for Ref {input_arn!r}"

    got = mc.get_router_input(Arn=input_arn)["RouterInput"]
    assert (got["Arn"], got["Id"], got["InputType"]) == (input_arn, out["InputId"], out["InputType"]), (
        f"GetRouterInput Arn/Id/InputType {(got['Arn'], got['Id'], got['InputType'])!r} vs "
        f"stack {(input_arn, out['InputId'], out['InputType'])!r}"
    )
    assert input_arn.endswith(f":routerInput:{got['Id']}"), f"Ref {input_arn!r} vs Id {got['Id']!r}"
    seen = {k: got.get(k) for k in ("Name", "MaximumBitrate", "RoutingScope", "Tier", "InputType")}
    assert seen == {
        "Name": input_name,
        "MaximumBitrate": _BITRATE,
        "RoutingScope": "REGIONAL",
        "Tier": "INPUT_20",
        "InputType": "STANDARD",
    }, f"GetRouterInput reads {seen!r}"
    standard = got["Configuration"].get("Standard", {})
    wiring = (standard.get("NetworkInterfaceArn"), standard.get("Protocol"),
              standard.get("ProtocolConfiguration", {}).get("Rtp", {}).get("Port"))
    assert wiring == (nif_arn, "RTP", _PORT), f"router input Standard configuration {standard!r}"
    assert got["Tags"].get("sim2real-role") == "contribution-input", f"tags {got['Tags']!r}"
    assert got["Tags"].get("sim2real") == stack, f"stack tag not propagated: {got['Tags']!r}"

    nif = mc.get_router_network_interface(Arn=nif_arn)["RouterNetworkInterface"]
    assert nif["Name"] == nif_name, f"network interface name {nif['Name']!r}"

    # Child before parent: dropping the input deletes it while the network interface answers.
    cf.update_stack(StackName=stack_id, TemplateBody=_template(nif_name, input_name, False))
    status = wait_stack(cf, stack_id, timeout_s=600.0)
    assert status == "UPDATE_COMPLETE", f"input-removing update ended {status!r}"
    until_raises(lambda: mc.get_router_input(Arn=input_arn), timeout_s=180.0)
    input_gone = (_NOT_FOUND_CODE, f"Not found: {input_arn}")
    expect_error(lambda: mc.get_router_input(Arn=input_arn), *input_gone)
    nif = mc.get_router_network_interface(Arn=nif_arn)["RouterNetworkInterface"]
    assert nif["Arn"] == nif_arn, f"network interface reads {nif['Arn']!r} after the input's delete"

    delete_stack(cf, stack_id)
    until_raises(lambda: mc.get_router_network_interface(Arn=nif_arn), timeout_s=180.0)
    nif_gone = (_NOT_FOUND_CODE, f"Not found: {nif_arn}")
    expect_error(lambda: mc.get_router_network_interface(Arn=nif_arn), *nif_gone)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
