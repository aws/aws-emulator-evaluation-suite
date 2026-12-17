"""deploy-iot-things-found-by-attribute-filter-across-list-things-pages."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-iot-things-found-by-attribute-filter-across-list-things-pages"
GROUP = "deploy"
SERVICES = ["cloudformation", "iot"]

# CloudFormation helpers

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

_MATCHING = ("ThingA", "ThingB", "ThingC")
_MAX_PAGES = 20


def _template(prefix, batch):
    resources = {}
    for logical in _MATCHING:
        resources[logical] = {"Type": "AWS::IoT::Thing", "Properties": {
            "ThingName": f"{prefix}-{logical.lower()}",
            "AttributePayload": {"Attributes": {"batch": batch, "slot": logical[-1].lower()}},
        }}
    # Same attribute name, a value that only shares the filter's prefix.
    resources["Other"] = {"Type": "AWS::IoT::Thing", "Properties": {
        "ThingName": f"{prefix}-other",
        "AttributePayload": {"Attributes": {"batch": f"{batch}x", "slot": "o"}},
    }}
    return json.dumps({"AWSTemplateFormatVersion": "2010-09-09", "Resources": resources})


def _walk(iot, batch):
    """Every ListThings page for batch=<batch>, one thing per page, following nextToken."""
    pages, token = [], None
    while True:
        kw = {"maxResults": 1, "attributeName": "batch", "attributeValue": batch}
        if token is not None:
            kw["nextToken"] = token
        resp = iot.list_things(**kw)
        pages.append(resp["things"])
        token = resp.get("nextToken")
        if not token:
            return pages
        assert len(pages) < _MAX_PAGES, f"more than {_MAX_PAGES} pages for one attribute value"


def _names(pages):
    return sorted(t["thingName"] for page in pages for t in page)


@tags("axis:happy-path", "cap:c2", "concern:deploy", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Stack-declared things matching an attribute filter are listed once each, one per page.

    nextToken leads through exactly the matching things; a thing whose value only extends the
    filter's is never listed, and after the stack's delete the filter lists nothing.
    """
    cf = ctx.client("cloudformation")
    iot = ctx.client("iot")
    stack = ctx.unique_name("sim2real-xsvc-iotlt-")
    batch = stack.rsplit("-", 1)[1]

    stack_id = create_stack(ctx, cf, stack, _template(stack, batch))
    status = wait_stack(cf, stack_id)
    assert status == "CREATE_COMPLETE", (
        f"stack ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    want = sorted(f"{stack}-{n.lower()}" for n in _MATCHING)

    pages = until(lambda: _walk(iot, batch), lambda p: _names(p) == want)
    sizes = [len(page) for page in pages]
    assert all(size <= 1 for size in sizes), f"page sizes {sizes!r} exceed maxResults 1"
    assert sum(sizes) == len(want), f"{sum(sizes)} listings for {len(want)} things"
    attrs = {t["thingName"]: t["attributes"] for page in pages for t in page}
    expected = {f"{stack}-{n.lower()}": {"batch": batch, "slot": n[-1].lower()} for n in _MATCHING}
    assert attrs == expected, f"listed attributes {attrs!r}, expected {expected!r}"
    other = iot.describe_thing(thingName=f"{stack}-other")["attributes"]
    assert other == {"batch": f"{batch}x", "slot": "o"}, f"the unmatched thing reads {other!r}"

    delete_stack(cf, stack_id)
    after = until(lambda: _walk(iot, batch), lambda p: _names(p) == [])
    assert _names(after) == [], f"after the stack's delete the filter lists {_names(after)!r}"
    gone = ("ResourceNotFoundException", f"Thing {ctx.account}:{want[0]} not found.")
    expect_error(lambda: iot.describe_thing(thingName=want[0]), *gone)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
