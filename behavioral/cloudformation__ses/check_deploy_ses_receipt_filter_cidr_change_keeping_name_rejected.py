"""deploy-ses-receipt-filter-cidr-change-keeping-name-rejected."""
from __future__ import annotations

import json
import re
import time

from behavioral_harness import tags

CHECK = "deploy-ses-receipt-filter-cidr-change-keeping-name-rejected"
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
_REGISTRY_FAILURE = re.compile(
    r'^Resource handler returned message: "(?P<text>.*)" '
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


def decisive_rows(events, *logical_ids):
    """``(logical id, status)`` of each non-IN_PROGRESS row, oldest first (subsequence asserts)."""
    return [
        (e["LogicalResourceId"], e["ResourceStatus"]) for e in events
        if not e["ResourceStatus"].endswith("_IN_PROGRESS")
        and (not logical_ids or e["LogicalResourceId"] in logical_ids)
    ]


# ---- Check-specific ----

# The replacement filter is created before the old one is removed, so SES refuses its kept Name.
_KEPT_NAME_REFUSAL = (
    "AlreadyExists",
    "Filter already exists: <name> (Service: Ses, Status Code: 400, Request ID: <id>)"
    " (SDK Attempt Count: <n>)",
)


def _doc(name, policy, cidr):
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {"Gate": {"Type": "AWS::SES::ReceiptFilter", "Properties": {
            "Filter": {"Name": name, "IpFilter": {"Policy": policy, "Cidr": cidr}}}}},
    })


def _rows_named(ses, *names):
    """{Name: IpFilter} for the ListReceiptFilters entries among ``names``."""
    return {row["Name"]: row["IpFilter"] for row in ses.list_receipt_filters()["Filters"]
            if row["Name"] in names}


def _cleanup_filter(ses, name):
    """Remove ``name`` if a failed run left it listed."""
    if _rows_named(ses, name):
        ses.delete_receipt_filter(FilterName=name)


def _events_since(cf, stack_id, seen):
    """The events that arrived after the first ``seen`` events, oldest first."""
    return stack_events(cf, stack_id)[seen:]


def _update_failure(events, account, *names):
    """``(HandlerErrorCode, message)`` of the one Gate UPDATE_FAILED row, run values masked."""
    reasons = [e.get("ResourceStatusReason") or "" for e in events
               if e["LogicalResourceId"] == "Gate" and e["ResourceStatus"] == "UPDATE_FAILED"]
    assert len(reasons) == 1, f"Gate UPDATE_FAILED rows {reasons!r}, expected exactly one"
    found = _REGISTRY_FAILURE.match(reasons[0])
    assert found is not None, f"Gate failed without a handler reason: {reasons[0]!r}"
    text = re.sub(r"((?:Extended )?Request ID): [^,;)]+", r"\1: <id>", found["text"])
    text = re.sub(r"SDK Attempt Count: \d+", "SDK Attempt Count: <n>", text)
    text = text.replace(account, "<account>")
    for name in sorted(names, key=len, reverse=True):
        text = text.replace(name, "<name>")
    return found["code"], text


@tags("axis:rejection", "cap:c3", "concern:deploy", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A stack update that changes a named ReceiptFilter's create-only IpFilter but keeps its Name
    fails with SES's AlreadyExists for that Name and rolls back with SES unchanged; the same change
    under a new Name replaces the filter.

    Reference: https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-ses-receiptfilter.html
    """
    cf = ctx.client("cloudformation")
    ses = ctx.client("ses")
    kept = ctx.unique_name("sim2real-ipf-keep-")
    renamed = ctx.unique_name("sim2real-ipf-renamed-")
    for name in (kept, renamed):
        ctx.on_cleanup(lambda n=name: _cleanup_filter(ses, n))

    stack_id = create_stack(ctx, cf, ctx.unique_name("sim2real-cfn-ipf-keep-"),
                            _doc(kept, "Allow", "192.0.2.64/26"))
    status = wait_stack(cf, stack_id)
    assert status == "CREATE_COMPLETE", f"stack create ended {status!r}"
    rows = until(lambda: _rows_named(ses, kept, renamed), lambda got: kept in got)
    assert rows == {kept: {"Policy": "Allow", "Cidr": "192.0.2.64/26"}}, f"after create {rows!r}"

    # Same Name, new Policy and Cidr: the replacement cannot take a name the old filter holds.
    seen = len(stack_events(cf, stack_id))
    cf.update_stack(StackName=stack_id, TemplateBody=_doc(kept, "Block", "198.51.100.0/25"))
    status = wait_stack(cf, stack_id, timeout_s=420.0)
    assert status == "UPDATE_ROLLBACK_COMPLETE", f"same-name replacement ended {status!r}"
    events = _events_since(cf, stack_id, seen)
    gate_rows = decisive_rows(events, "Gate")
    # The forward update's first decisive Gate row is its failure; later rows are the rollback.
    assert gate_rows[:1] == [("Gate", "UPDATE_FAILED")], f"Gate rows of the update {gate_rows!r}"
    got = _update_failure(events, ctx.account, kept, renamed)
    assert got == _KEPT_NAME_REFUSAL, f"handler refusal {got!r}, expected {_KEPT_NAME_REFUSAL!r}"
    rows = _rows_named(ses, kept, renamed)
    assert rows == {kept: {"Policy": "Allow", "Cidr": "192.0.2.64/26"}}, (
        f"after the refused update SES lists {rows!r}; the filter must be unchanged"
    )

    # Control: the identical Policy and Cidr under a new Name is accepted as a replacement.
    cf.update_stack(StackName=stack_id, TemplateBody=_doc(renamed, "Block", "198.51.100.0/25"))
    status = wait_stack(cf, stack_id, timeout_s=420.0)
    assert status == "UPDATE_COMPLETE", f"renamed replacement ended {status!r}"
    rows = until(lambda: _rows_named(ses, kept, renamed), lambda got: kept not in got)
    assert rows == {renamed: {"Policy": "Block", "Cidr": "198.51.100.0/25"}}, (
        f"after the renamed replacement SES lists {rows!r}"
    )

    delete_stack(cf, stack_id)
    rows = until(lambda: _rows_named(ses, kept, renamed), lambda got: not got)
    assert rows == {}, f"after the stack delete SES lists {rows!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
