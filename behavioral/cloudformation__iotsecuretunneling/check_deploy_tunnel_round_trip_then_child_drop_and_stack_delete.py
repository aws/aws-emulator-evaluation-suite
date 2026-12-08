"""deploy-tunnel-round-trip-then-child-drop-and-stack-delete."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-tunnel-round-trip-then-child-drop-and-stack-delete"
GROUP = "deploy"
SERVICES = ["cloudformation", "iotsecuretunneling"]

# ---- CloudFormation helpers ----

_TERMINAL = frozenset({
    "CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED",
    "DELETE_COMPLETE", "DELETE_FAILED", "UPDATE_COMPLETE", "UPDATE_ROLLBACK_COMPLETE",
    "UPDATE_FAILED", "UPDATE_ROLLBACK_FAILED", "IMPORT_COMPLETE", "IMPORT_ROLLBACK_COMPLETE",
    "IMPORT_ROLLBACK_FAILED",
})
_DELETE_BUDGET_S = 600.0  # per stack


def paginate(client, op, key, **kw):
    """Every item under ``key`` across all pages of ``op``; an undeclared ``key`` fails."""
    model = client.meta.service_model.operation_model(client.meta.method_to_api_mapping[op])
    assert key in model.output_shape.members, f"{op} output has no member {key!r}"
    return [x for page in client.get_paginator(op).paginate(**kw) for x in page.get(key, [])]


def wait_stack(cf, stack_id, terminal=_TERMINAL, timeout_s=300.0):
    """Poll DescribeStacks by StackId every 2 s until a status in ``terminal``; return it.

    Every error propagates."""
    deadline = time.monotonic() + timeout_s
    while True:
        status = cf.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
        if status in terminal:
            return status
        if time.monotonic() > deadline:
            raise AssertionError(f"stack {stack_id} still {status!r} after {timeout_s:.0f}s")
        time.sleep(2)


def delete_stack(cf, stack_id):
    """Delete by StackId; raise with each resource's reason unless DELETE_COMPLETE."""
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
    """Poll ``fn()`` every 2 s until it raises a ClientError; a success past the deadline fails."""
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
    """Poll ``fn()`` every 2 s until ``done(result)``; return it, or fail past the deadline."""
    deadline = time.monotonic() + timeout_s
    while True:
        result = fn()
        if done(result):
            return result
        if time.monotonic() > deadline:
            raise AssertionError(f"not settled after {timeout_s:.0f}s: {result!r}")
        time.sleep(2)


def delete_stack_named(cf, name, stack_id=None):
    """delete_stack by ``stack_id``, else by ``name``; a stack never accepted is skipped."""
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
    """CreateStack tagged sim2real=<name>; cleanup is registered first."""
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


# ---- Check-specific: the template, then run(). ----

_SERVICES_PORTS = ["SSH", "RDP"]


def _teardown(undo, *not_found):
    """A cleanup running ``undo()`` where a failed delete raises; only ``not_found`` means gone."""

    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _error_of(fn):
    """``(code, message)`` of the ClientError ``fn()`` raises; a success fails the check."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"].get("Code"), exc.response["Error"].get("Message")
    raise AssertionError(f"expected a refusal but the call succeeded: {result!r}")


def _masked_error(fn, tunnel_id):
    """``(code, message)`` of ``fn()``'s refusal with this run's ``tunnel_id`` shown as <id>."""
    code, message = _error_of(fn)
    return code, (message or "").replace(tunnel_id, "<id>")


_GONE = ("ResourceNotFoundException", "Tunnel <id> does not exist.")


def _tunnel(description, minutes, label):
    return {"Type": "AWS::IoTSecureTunneling::Tunnel", "Properties": {
        "Description": description,
        "DestinationConfig": {"ThingName": {"Ref": "Device"}, "Services": _SERVICES_PORTS},
        "TimeoutConfig": {"MaxLifetimeTimeoutMinutes": minutes},
        "Tags": [{"Key": "sim2real-tunnel-label", "Value": label}],
    }}


def _template(thing, label, with_spare=True):
    resources = {
        "Device": {"Type": "AWS::IoT::Thing", "Properties": {"ThingName": thing}},
        "Primary": _tunnel("sim2real primary tunnel to a device", 45, label),
    }
    outputs = {
        "PrimaryRef": {"Value": {"Ref": "Primary"}},
        "PrimaryArn": {"Value": {"Fn::GetAtt": ["Primary", "TunnelArn"]}},
        "PrimaryId": {"Value": {"Fn::GetAtt": ["Primary", "TunnelId"]}},
        "PrimaryStatus": {"Value": {"Fn::GetAtt": ["Primary", "Status"]}},
    }
    if with_spare:
        resources["Spare"] = _tunnel("sim2real spare tunnel to a device", 15, "spare")
        outputs["SpareId"] = {"Value": {"Fn::GetAtt": ["Spare", "TunnelId"]}}
    return json.dumps({"AWSTemplateFormatVersion": "2010-09-09",
                       "Resources": resources, "Outputs": outputs})


def _tunnels_for_thing(ist, thing):
    """ListTunnels filtered by thing name, every page, as {tunnelId: summary}."""
    found, token = {}, None
    while True:
        kw = {"thingName": thing, "maxResults": 100}
        if token:
            kw["nextToken"] = token
        page = ist.list_tunnels(**kw)
        for summary in page.get("tunnelSummaries", []):
            found[summary["tunnelId"]] = summary
        token = page.get("nextToken")
        if not token:
            return found


def _failures(cf, stack_id):
    """``(logical id, status, reason)`` of every *_FAILED event, oldest first."""
    return [(e["LogicalResourceId"], e["ResourceStatus"], e.get("ResourceStatusReason"))
            for e in stack_events(cf, stack_id) if e["ResourceStatus"].endswith("_FAILED")]


def _tag_map(ist, arn):
    return {t["key"]: t["value"] for t in ist.list_tags_for_resource(resourceArn=arn)["tags"]}


@tags("axis:happy-path", "cap:c1", "concern:deploy", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A CloudFormation secure tunnel reads back through IoT Secure Tunneling with every property.

    A tag update keeps the same open tunnel, dropping a sibling deletes only it, and stack delete
    deletes the remaining tunnel.
    """
    cf = ctx.client("cloudformation")
    ist = ctx.client("iotsecuretunneling")
    stack = ctx.unique_name("sim2real-cfntun-rt-")
    thing = ctx.unique_name("sim2real-cfntun-thing-")

    stack_id = create_stack(ctx, cf, stack, _template(thing, "first"))
    status = wait_stack(cf, stack_id)
    out = stack_outputs(cf, stack_id)
    for key in ("PrimaryId", "SpareId"):
        if key in out:
            ctx.on_cleanup(_teardown(
                lambda tid=out[key]: ist.close_tunnel(tunnelId=tid, delete=True),
                "ResourceNotFoundException"))
    assert status == "CREATE_COMPLETE", (
        f"stack ended {status!r}: {_failures(cf, stack_id)!r}"
    )
    partition = stack_id.split(":")[1]
    primary_id, spare_id = out["PrimaryId"], out["SpareId"]
    arn = f"arn:{partition}:iot:{ctx.region}:{ctx.account}:tunnel/{primary_id}"

    # Ref against an independent list filtered by the destination thing, polled until both appear.
    listed = until(lambda: _tunnels_for_thing(ist, thing), lambda m: len(m) == 2)
    assert set(listed) == {primary_id, spare_id}, f"ListTunnels ids {sorted(listed)!r}"
    assert (out["PrimaryRef"], out["PrimaryArn"], listed[primary_id]["tunnelArn"]) == (
        arn, arn, arn), (
        f"Ref {out['PrimaryRef']!r}, GetAtt {out['PrimaryArn']!r}, "
        f"listed {listed[primary_id]['tunnelArn']!r}, expected {arn!r}"
    )

    tunnel = ist.describe_tunnel(tunnelId=primary_id)["tunnel"]
    got = {
        "tunnelArn": tunnel["tunnelArn"],
        "status": tunnel["status"],
        "description": tunnel.get("description"),
        "destinationConfig": tunnel.get("destinationConfig"),
        "timeoutConfig": tunnel.get("timeoutConfig"),
    }
    want = {
        "tunnelArn": arn,
        "status": "OPEN",
        "description": "sim2real primary tunnel to a device",
        "destinationConfig": {"thingName": thing, "services": _SERVICES_PORTS},
        "timeoutConfig": {"maxLifetimeTimeoutMinutes": 45},
    }
    assert got == want, f"DescribeTunnel {got!r}, expected {want!r}"
    assert out["PrimaryStatus"] == tunnel["status"], (
        f"GetAtt Status {out['PrimaryStatus']!r} != DescribeTunnel {tunnel['status']!r}"
    )
    first_tags = until(lambda: _tag_map(ist, arn),
                       lambda m: m.get("sim2real-tunnel-label") == "first")
    want_tags = {"sim2real-tunnel-label": "first", "sim2real": stack}
    assert {k: first_tags.get(k) for k in want_tags} == want_tags, f"tags {first_tags!r}"

    # Update: a new tag value on Primary, and Spare dropped from the template.
    cf.update_stack(StackName=stack_id, TemplateBody=_template(thing, "second", with_spare=False))
    status = wait_stack(cf, stack_id)
    assert status == "UPDATE_COMPLETE", (
        f"update ended {status!r}: {_failures(cf, stack_id)!r}"
    )
    second_tags = until(lambda: _tag_map(ist, arn),
                        lambda m: m.get("sim2real-tunnel-label") == "second")
    assert {k: second_tags.get(k) for k in want_tags} == {**want_tags,
                                                          "sim2real-tunnel-label": "second"}, (
        f"tags after the update {second_tags!r}"
    )
    after = ist.describe_tunnel(tunnelId=primary_id)["tunnel"]
    assert (after["status"], after["createdAt"]) == ("OPEN", tunnel["createdAt"]), (
        f"the updated tunnel reads status {after['status']!r}, "
        f"createdAt {after['createdAt']!r} vs {tunnel['createdAt']!r}"
    )
    # The dropped sibling is gone while the stack and Primary still answer.
    until_raises(lambda: ist.describe_tunnel(tunnelId=spare_id))
    got = _masked_error(lambda: ist.describe_tunnel(tunnelId=spare_id), spare_id)
    assert got == _GONE, f"DescribeTunnel of the dropped tunnel {got!r}, expected {_GONE!r}"
    remaining = until(lambda: _tunnels_for_thing(ist, thing), lambda m: spare_id not in m)
    assert sorted(remaining) == [primary_id], f"ListTunnels after the drop {sorted(remaining)!r}"

    delete_stack(cf, stack_id)
    until_raises(lambda: ist.describe_tunnel(tunnelId=primary_id))
    got = _masked_error(lambda: ist.describe_tunnel(tunnelId=primary_id), primary_id)
    assert got == _GONE, f"DescribeTunnel after stack delete {got!r}, expected {_GONE!r}"
    got = _masked_error(lambda: ist.rotate_tunnel_access_token(tunnelId=primary_id,
                                                               clientMode="SOURCE"), primary_id)
    assert got == _GONE, f"RotateTunnelAccessToken after stack delete {got!r}, expected {_GONE!r}"

if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
