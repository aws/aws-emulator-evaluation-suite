"""deploy-tunnel-to-thing-that-does-not-exist-rejected."""
from __future__ import annotations

import json
import re
import time

from behavioral_harness import tags

CHECK = "deploy-tunnel-to-thing-that-does-not-exist-rejected"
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
_HANDLER_REASON = re.compile(
    r'^Resource handler returned message: "(?P<message>.*)" '
    r"\(RequestToken: [0-9a-f-]+, HandlerErrorCode: (?P<code>[A-Za-z]+)\)$",
    re.DOTALL,
)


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


def stack_events(cf, stack_id):
    """Every DescribeStackEvents row of the stack, oldest first."""
    return paginate(cf, "describe_stack_events", "StackEvents", StackName=stack_id)[::-1]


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


def _template(thing, target):
    """A thing named ``thing`` and a tunnel whose destination names ``target``."""
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "Device": {"Type": "AWS::IoT::Thing", "Properties": {"ThingName": thing}},
            "Link": {"Type": "AWS::IoTSecureTunneling::Tunnel", "DependsOn": "Device",
                     "Properties": {
                         "Description": "sim2real tunnel to a named device",
                         "DestinationConfig": {"ThingName": target, "Services": ["SSH"]},
                         "TimeoutConfig": {"MaxLifetimeTimeoutMinutes": 20},
                     }},
        },
        "Outputs": {"LinkId": {"Value": {"Fn::GetAtt": ["Link", "TunnelId"]}}},
    })


def _tunnel_ids_for_thing(ist, thing):
    """Every tunnel id ListTunnels returns for ``thing``, across pages."""
    ids, token = [], None
    while True:
        kw = {"thingName": thing, "maxResults": 100}
        if token:
            kw["nextToken"] = token
        page = ist.list_tunnels(**kw)
        ids += [s["tunnelId"] for s in page.get("tunnelSummaries", [])]
        token = page.get("nextToken")
        if not token:
            return ids


@tags("axis:rejection", "cap:c1", "concern:deploy", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A CloudFormation tunnel whose destination thing does not exist fails and rolls back.

    The handler refuses the missing thing and no tunnel to it exists, while the same template
    naming the stack's own thing deploys an open tunnel.
    """
    cf = ctx.client("cloudformation")
    ist = ctx.client("iotsecuretunneling")
    good_thing = ctx.unique_name("sim2real-cfntun-dev-ok-")
    bad_thing = ctx.unique_name("sim2real-cfntun-dev-bad-")
    missing = ctx.unique_name("sim2real-cfntun-nothing-")

    # Positive control: the destination is the thing the same template declares.
    good_id = create_stack(ctx, cf, ctx.unique_name("sim2real-cfntun-ok-"),
                           _template(good_thing, good_thing))
    status = wait_stack(cf, good_id)
    assert status == "CREATE_COMPLETE", f"control stack ended {status!r}"
    outputs = cf.describe_stacks(StackName=good_id)["Stacks"][0].get("Outputs", [])
    link_id = {o["OutputKey"]: o["OutputValue"] for o in outputs}["LinkId"]
    tunnel = ist.describe_tunnel(tunnelId=link_id)["tunnel"]
    got = (tunnel["status"], tunnel["destinationConfig"])
    assert got == ("OPEN", {"thingName": good_thing, "services": ["SSH"]}), (
        f"control tunnel reads {got!r}"
    )

    # Break exactly one thing: the destination names a thing nobody created.
    bad_id = create_stack(ctx, cf, ctx.unique_name("sim2real-cfntun-bad-"),
                          _template(bad_thing, missing))
    status = wait_stack(cf, bad_id)
    assert status == "ROLLBACK_COMPLETE", f"rejected stack ended {status!r}"
    rows = validation_rows(cf, bad_id)
    assert rows == [], f"refused by early validation, not by the handler: {rows!r}"
    reason = failed_reason(stack_events(cf, bad_id), "Link")
    got = handler_reason(reason, ctx.account, missing)
    want = (
        "Thing <name> does not exist (Service: IoTSecureTunneling; Operation: OpenTunnel; "
        "Status Code: 400; Error Code: ValidationException; Request ID: <id>)",
        "InvalidRequest",
    )
    assert got == want, f"handler reason {got!r}, expected {want!r}"

    # No tunnel to the missing thing is listed, while the control's tunnel is listed by its thing.
    stray = _tunnel_ids_for_thing(ist, missing)
    assert stray == [], f"{len(stray)} tunnel(s) to the missing thing are listed"
    listed = _tunnel_ids_for_thing(ist, good_thing)
    assert listed == [link_id], f"ListTunnels for the control thing returned {len(listed)} id(s)"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
