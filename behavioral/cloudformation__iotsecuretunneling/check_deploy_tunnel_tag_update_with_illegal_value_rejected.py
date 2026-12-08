"""deploy-tunnel-tag-update-with-illegal-value-rejected."""
from __future__ import annotations

import json
import re
import time

from behavioral_harness import tags

CHECK = "deploy-tunnel-tag-update-with-illegal-value-rejected"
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


def _template(thing, label):
    """A thing and a tunnel to it carrying one tag whose value is ``label``."""
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "Box": {"Type": "AWS::IoT::Thing", "Properties": {"ThingName": thing}},
            "Pipe": {"Type": "AWS::IoTSecureTunneling::Tunnel", "Properties": {
                "DestinationConfig": {"ThingName": {"Ref": "Box"}, "Services": ["HTTP"]},
                "TimeoutConfig": {"MaxLifetimeTimeoutMinutes": 25},
                "Tags": [{"Key": "sim2real-stage", "Value": label}],
            }},
        },
        "Outputs": {"PipeArn": {"Value": {"Ref": "Pipe"}},
                    "PipeId": {"Value": {"Fn::GetAtt": ["Pipe", "TunnelId"]}}},
    })


def _stage_tag(ist, arn):
    """The value of the tunnel's ``sim2real-stage`` tag, or None."""
    found = {t["key"]: t["value"] for t in ist.list_tags_for_resource(resourceArn=arn)["tags"]}
    return found.get("sim2real-stage")


def _settled(fn, want, timeout_s=90.0):
    """Poll ``fn()`` every 2 s until it returns ``want``; return the last value read."""
    deadline = time.monotonic() + timeout_s
    while True:
        value = fn()
        if value == want or time.monotonic() > deadline:
            return value
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "concern:deploy", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A stack update giving a tunnel tag a value with '#' is refused and rolls back.

    The tunnel keeps its earlier tag value and stays open, and the same update with a legal value
    then completes on the same tunnel.
    """
    cf = ctx.client("cloudformation")
    ist = ctx.client("iotsecuretunneling")
    stack = ctx.unique_name("sim2real-cfntun-tag-")
    thing = ctx.unique_name("sim2real-cfntun-tagdev-")

    stack_id = create_stack(ctx, cf, stack, _template(thing, "alpha"))
    status = wait_stack(cf, stack_id)
    assert status == "CREATE_COMPLETE", f"stack ended {status!r}"
    out = {o["OutputKey"]: o["OutputValue"]
           for o in cf.describe_stacks(StackName=stack_id)["Stacks"][0].get("Outputs", [])}
    arn, tunnel_id = out["PipeArn"], out["PipeId"]
    first = ist.describe_tunnel(tunnelId=tunnel_id)["tunnel"]
    seen = _settled(lambda: _stage_tag(ist, arn), "alpha")
    assert (first["tunnelArn"], first["status"], seen) == (arn, "OPEN", "alpha"), (
        f"created tunnel reads status {first['status']!r}, tag {seen!r}, ARN matches Ref: "
        f"{first['tunnelArn'] == arn}"
    )

    # Break exactly one thing: the tag value carries a character outside the tag value pattern.
    cf.update_stack(StackName=stack_id, TemplateBody=_template(thing, "beta#one"))
    status = wait_stack(cf, stack_id)
    assert status == "UPDATE_ROLLBACK_COMPLETE", f"refused update ended {status!r}"
    rows = validation_rows(cf, stack_id)
    assert rows == [], f"refused by early validation, not by the handler: {rows!r}"
    reason = failed_reason(stack_events(cf, stack_id), "Pipe", "UPDATE_FAILED")
    got = handler_reason(reason, ctx.account, stack, thing, tunnel_id)
    want = (
        "1 validation error detected: Value 'beta#one' at 'tags.1.member.value' failed to "
        "satisfy constraint: Member must satisfy regular expression pattern: "
        "^([\\p{L}\\p{Z}\\p{N}_.:/=+\\-@]*)$ (Service: IoTSecureTunneling; "
        "Operation: TagResource; Status Code: 400; Error Code: ValidationException; "
        "Request ID: <id>)",
        "InvalidRequest",
    )
    assert got == want, f"handler reason {got!r}, expected {want!r}"
    kept = ist.describe_tunnel(tunnelId=tunnel_id)["tunnel"]
    seen = _settled(lambda: _stage_tag(ist, arn), "alpha")
    assert (kept["status"], kept["createdAt"], seen) == ("OPEN", first["createdAt"], "alpha"), (
        f"after the refused update the tunnel reads status {kept['status']!r}, tag {seen!r}"
    )

    # Restore: the identical update with a legal value completes on the same tunnel.
    cf.update_stack(StackName=stack_id, TemplateBody=_template(thing, "beta-one"))
    status = wait_stack(cf, stack_id)
    assert status == "UPDATE_COMPLETE", f"legal update ended {status!r}"
    seen = _settled(lambda: _stage_tag(ist, arn), "beta-one")
    after = ist.describe_tunnel(tunnelId=tunnel_id)["tunnel"]
    want_after = ("OPEN", first["createdAt"], "beta-one")
    assert (after["status"], after["createdAt"], seen) == want_after, (
        f"after the legal update the tunnel reads status {after['status']!r}, tag {seen!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
