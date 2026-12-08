"""deploy-outposts-outpost-unknown-site-id-rejected-and-rolled-back."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-outposts-outpost-unknown-site-id-rejected-and-rolled-back"
GROUP = "deploy"
SERVICES = ["cloudformation", "outposts"]

# ---- CloudFormation helpers ----

_TERMINAL = frozenset({
    "CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED",
    "DELETE_COMPLETE", "DELETE_FAILED", "UPDATE_COMPLETE", "UPDATE_ROLLBACK_COMPLETE",
    "UPDATE_FAILED", "UPDATE_ROLLBACK_FAILED", "IMPORT_COMPLETE", "IMPORT_ROLLBACK_COMPLETE",
    "IMPORT_ROLLBACK_FAILED",
})
_DELETE_BUDGET_S = 600.0  # per-stack delete deadline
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
    """CreateStack tagged sim2real=<name>, its delete registered first so an accepted stack is
    removed even if the call raises."""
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

# Well-formed (os- and 17 hex digits) but naming no Site: only the service can refuse it.
_ABSENT_SITE = "os-0123456789abcdef0"
_OUTPOST_ID = re.compile(r"^op-[0-9a-f]{17}$")
_REJECTED = (
    f"siteId={_ABSENT_SITE} (Service: Outposts; Operation: CreateOutpost; Status Code: 404; "
    "Error Code: NotFoundException; Request ID: <id>)",
    "NotFound",
)
_ADDRESS = {
    "ContactName": "Mary Major",
    "ContactPhoneNumber": "+61255500000",
    "AddressLine1": "1 Example Street",
    "City": "Portland",
    "StateOrRegion": "OR",
    "PostalCode": "97201",
    "CountryCode": "US",
}


def _template(site_name, outpost_name, site_ref):
    """A Site and an Outpost whose SiteId is ``site_ref``: the Site's GetAtt or a literal."""
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "Site": {"Type": "AWS::Outposts::Site", "Properties": {
                "Name": site_name,
                # GetAtt on a Site reads both of its addresses.
                "OperatingAddress": dict(_ADDRESS),
                "ShippingAddress": dict(_ADDRESS),
            }},
            "Rack": {"Type": "AWS::Outposts::Outpost", "Properties": {
                "Name": outpost_name,
                "SiteId": site_ref,
                "AvailabilityZone": {"Fn::Select": [0, {"Fn::GetAZs": ""}]},
                "SupportedHardwareType": "RACK",
            }},
        },
        "Outputs": {
            "RackIdAtt": {"Value": {"Fn::GetAtt": ["Rack", "OutpostId"]}},
            "RackArnAtt": {"Value": {"Fn::GetAtt": ["Rack", "OutpostArn"]}},
        },
    })


def _named(outposts, name):
    """Every ListOutposts entry named ``name``, across all pages."""
    return [o for o in paginate(outposts, "list_outposts", "Outposts") if o.get("Name") == name]


def _held_absent(fn, window_s):
    """Poll ``fn()`` every 2 s, at least twice, for ``window_s``; fail on the first non-empty read."""
    deadline = time.monotonic() + window_s
    reads = 0
    while True:
        result = fn()
        reads += 1
        assert result == [], f"listed after {reads} read(s): {result!r}"
        if reads >= 2 and time.monotonic() > deadline:
            return
        time.sleep(2)


@tags("axis:rejection", "cap:c3", "concern:deploy", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A stack Outpost naming a Site that does not exist is refused and the stack rolls back.

    The twin stack whose Outpost takes its own Site's id deploys, and Outposts lists it.
    """
    cf = ctx.client("cloudformation")
    outposts = ctx.client("outposts")
    good_rack = ctx.unique_name("sim2real-cfnop-ns-good-")
    bad_rack = ctx.unique_name("sim2real-cfnop-ns-bad-")

    # Positive control: the same template with SiteId taken from the stack's own Site.
    good_stack = ctx.unique_name("sim2real-cfnop-ns-goodstack-")
    good_id = create_stack(ctx, cf, good_stack, _template(
        ctx.unique_name("sim2real-cfnop-ns-goodsite-"), good_rack,
        {"Fn::GetAtt": ["Site", "SiteId"]}))
    status = wait_stack(cf, good_id)
    assert status == "CREATE_COMPLETE", f"control stack ended {status!r}"
    good_out = stack_outputs(cf, good_id)
    good_outpost = good_out["RackIdAtt"]
    assert _OUTPOST_ID.match(good_outpost), f"GetAtt OutpostId {good_outpost!r} is not op-<17 hex>"
    assert good_out["RackArnAtt"].endswith(f":outpost/{good_outpost}"), (
        f"GetAtt OutpostArn {good_out['RackArnAtt']!r} does not end with GetAtt OutpostId"
    )
    started = time.monotonic()
    listed = until(lambda: _named(outposts, good_rack), bool)
    list_latency_s = time.monotonic() - started
    assert [o["OutpostId"] for o in listed] == [good_outpost], (
        f"ListOutposts by the control's name found {[o.get('OutpostId') for o in listed]!r}"
    )

    bad_stack = ctx.unique_name("sim2real-cfnop-ns-badstack-")
    bad_id = create_stack(ctx, cf, bad_stack, _template(
        ctx.unique_name("sim2real-cfnop-ns-badsite-"), bad_rack, _ABSENT_SITE))
    status = wait_stack(cf, bad_id)
    assert status == "ROLLBACK_COMPLETE", f"rejected stack ended {status!r}"
    rows = validation_rows(cf, bad_id)
    assert rows == [], f"refused by early validation, not by the handler: {rows!r}"
    reason = failed_reason(stack_events(cf, bad_id), "Rack")
    got = handler_reason(reason, ctx.account, bad_rack)
    assert got == _REJECTED, f"handler reason {got!r}, expected {_REJECTED!r}"

    # The handler's 404 is the barrier: no Rack event ever carries a physical id.
    rack_ids = [e.get("PhysicalResourceId") for e in stack_events(cf, bad_id)
                if e["LogicalResourceId"] == "Rack"]
    assert rack_ids and not any(rack_ids), f"refused Rack carries physical ids {rack_ids!r}"
    # And no Outpost by the refused name lists within 3x the control's own listing latency.
    _held_absent(lambda: _named(outposts, bad_rack), 3 * list_latency_s)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
