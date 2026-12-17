"""deploy-ses-receipt-filter-replacement-onto-taken-name-rejected."""
from __future__ import annotations

import json
import re
import time

from behavioral_harness import tags

CHECK = "deploy-ses-receipt-filter-replacement-onto-taken-name-rejected"
GROUP = "deploy"
SERVICES = ["cloudformation", "ses"]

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


# ---- Check-specific ----

_TAKEN_REASON = (
    "Filter already exists: <name> "
    "(Service: Ses, Status Code: 400, Request ID: <id>) (SDK Attempt Count: <n>)",
    "AlreadyExists",
)


def _stack_body(filter_name, cidr):
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "InboundRange": {
                "Type": "AWS::SES::ReceiptFilter",
                "Properties": {"Filter": {
                    "Name": filter_name,
                    "IpFilter": {"Policy": "Allow", "Cidr": cidr},
                }},
            },
        },
    })


def _ranges(ses, *names):
    """{name: IpFilter} of the ListReceiptFilters rows named in ``names``."""
    return {f["Name"]: f["IpFilter"] for f in ses.list_receipt_filters()["Filters"]
            if f["Name"] in names}


def _remove_if_listed(ses, name):
    """Delete ``name`` when SES still lists it."""
    if _ranges(ses, name):
        ses.delete_receipt_filter(FilterName=name)


def _update_status(cf, stack_id, body):
    cf.update_stack(StackName=stack_id, TemplateBody=body)
    return wait_stack(cf, stack_id, timeout_s=420.0)


def _physical(cf, stack_id):
    res = cf.describe_stack_resource(StackName=stack_id, LogicalResourceId="InboundRange")
    return res["StackResourceDetail"]["PhysicalResourceId"]


@tags("axis:rejection", "cap:c3", "concern:deploy", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A ReceiptFilter replacement onto a name another filter holds fails and rolls back,
    leaving the original and the other filter intact; the same update to a free name succeeds.

    Reference: https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-ses-receiptfilter.html
    """
    cf = ctx.client("cloudformation")
    ses = ctx.client("ses")
    original = ctx.unique_name("sim2real-ipf-orig-")
    taken = ctx.unique_name("sim2real-ipf-held-")
    free = ctx.unique_name("sim2real-ipf-free-")

    ses.create_receipt_filter(Filter={
        "Name": taken, "IpFilter": {"Policy": "Allow", "Cidr": "203.0.113.0/24"}})
    ctx.on_cleanup(lambda: _remove_if_listed(ses, taken))
    for name in (original, free):
        ctx.on_cleanup(lambda n=name: _remove_if_listed(ses, n))

    stack_id = create_stack(ctx, cf, ctx.unique_name("sim2real-cfn-ipf-taken-"),
                            _stack_body(original, "192.0.2.0/26"))
    status = wait_stack(cf, stack_id)
    assert status == "CREATE_COMPLETE", f"stack create ended {status!r}"
    seen = until(lambda: _ranges(ses, original, taken, free), lambda got: original in got)
    assert seen == {original: {"Policy": "Allow", "Cidr": "192.0.2.0/26"},
                    taken: {"Policy": "Allow", "Cidr": "203.0.113.0/24"}}, f"before: {seen!r}"

    # Break one thing: the replacement's new name is already held by another filter.
    status = _update_status(cf, stack_id, _stack_body(taken, "198.51.100.64/26"))
    assert status == "UPDATE_ROLLBACK_COMPLETE", f"update onto a held name ended {status!r}"
    reason = failed_reason(stack_events(cf, stack_id), "InboundRange", "UPDATE_FAILED")
    got = handler_reason(reason, ctx.account, original, taken, free)
    assert got == _TAKEN_REASON, f"handler reason {got!r}, expected {_TAKEN_REASON!r}"
    assert _physical(cf, stack_id) == original, f"physical id {_physical(cf, stack_id)!r}"
    seen = _ranges(ses, original, taken, free)
    assert seen == {original: {"Policy": "Allow", "Cidr": "192.0.2.0/26"},
                    taken: {"Policy": "Allow", "Cidr": "203.0.113.0/24"}}, (
        f"after the rolled-back update SES lists {seen!r}"
    )

    # The identical replacement onto a free name succeeds and retires the original.
    status = _update_status(cf, stack_id, _stack_body(free, "198.51.100.64/26"))
    assert status == "UPDATE_COMPLETE", f"update onto a free name ended {status!r}"
    assert _physical(cf, stack_id) == free, f"physical id {_physical(cf, stack_id)!r}"
    seen = until(lambda: _ranges(ses, original, taken, free), lambda got: original not in got)
    assert seen == {free: {"Policy": "Allow", "Cidr": "198.51.100.64/26"},
                    taken: {"Policy": "Allow", "Cidr": "203.0.113.0/24"}}, (
        f"after the replacement SES lists {seen!r}"
    )

    delete_stack(cf, stack_id)
    seen = until(lambda: _ranges(ses, original, taken, free), lambda got: free not in got)
    assert seen == {taken: {"Policy": "Allow", "Cidr": "203.0.113.0/24"}}, (
        f"after the stack delete SES lists {seen!r}; the filter it never owned must remain"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
