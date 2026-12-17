"""deploy-accessanalyzer-named-analyzer-type-change-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-accessanalyzer-named-analyzer-type-change-rejected"
GROUP = "deploy"
SERVICES = ["accessanalyzer", "cloudformation"]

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


# ---- Check-specific ----

_NOT_THERE = ("ResourceNotFoundException", "Analyzer not found")


def _fixed_name_template(name, zone, note):
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {"Pinned": {"Type": "AWS::AccessAnalyzer::Analyzer", "Properties": {
            "AnalyzerName": name,
            "Type": zone,
            "Tags": [{"Key": "sim2real-note", "Value": note}],
        }}},
    })


_HANDLER_CODE = re.compile(
    r"^Resource handler returned message: .* \(RequestToken: [0-9a-f-]+, "
    r"HandlerErrorCode: (?P<code>[A-Za-z]+)\)$",
    re.DOTALL,
)


def _rows_since(events, start_index):
    """Decisive ``(logical id, status)`` rows of the events after ``start_index``."""
    return decisive_rows(events[start_index:])


def _pinned_change(cf, stack_id, body):
    """``(Action, Replacement, {(Attribute, Name, RequiresRecreation)})`` previewed for ``body``."""
    change_set_id = cf.create_change_set(StackName=stack_id, ChangeSetName="sim2real-pin-type",
                                         ChangeSetType="UPDATE", TemplateBody=body)["Id"]
    described = until(lambda: cf.describe_change_set(ChangeSetName=change_set_id),
                      lambda d: d["Status"] in ("CREATE_COMPLETE", "FAILED"))
    assert described["Status"] == "CREATE_COMPLETE", (
        f"change set ended {described['Status']!r}: {described.get('StatusReason')!r}"
    )
    assert not described.get("NextToken"), "change set description spans more than one page"
    rows = [c["ResourceChange"] for c in described["Changes"]
            if c["ResourceChange"]["LogicalResourceId"] == "Pinned"]
    assert len(rows) == 1, f"expected one Pinned change, got {rows!r}"
    targets = {(d["Target"]["Attribute"], d["Target"].get("Name"),
                d["Target"].get("RequiresRecreation")) for d in rows[0].get("Details", [])}
    cf.delete_change_set(ChangeSetName=change_set_id)
    return rows[0]["Action"], rows[0].get("Replacement"), targets


def _note(aa, arn):
    return aa.list_tags_for_resource(resourceArn=arn)["tags"].get("sim2real-note")


@tags("axis:rejection", "cap:c2", "concern:deploy", "concern:negative-classes", "plane:control",
      "resource:account-singleton:accessanalyzer-account-analyzer")
def run(ctx) -> None:
    """A custom-named analyzer cannot take a new Type: replacing it would reuse the name.

    The previewed replacement's create is refused AlreadyExists and the stack rolls back to the
    same ACCOUNT analyzer, while a tag-only update of the same stack completes in place.
    """
    cf = ctx.client("cloudformation")
    aa = ctx.client("accessanalyzer")
    stack = ctx.unique_name("sim2real-cfnaa-pin-")
    name = ctx.unique_name("sim2real-cfnaa-pin-an-")

    # A single ACCOUNT analyzer per account and Region: the stack's needs a free slot.
    present = paginate(aa, "list_analyzers", "analyzers", type="ACCOUNT")
    assert not present, f"precondition: {len(present)} ACCOUNT analyzer(s) hold the slot"

    stack_id = create_stack(ctx, cf, stack, _fixed_name_template(name, "ACCOUNT", "one"))
    status = wait_stack(cf, stack_id)
    assert status == "CREATE_COMPLETE", (
        f"stack ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    created = aa.get_analyzer(analyzerName=name)["analyzer"]
    assert created["type"] == "ACCOUNT", f"analyzer {created!r}"
    assert re.fullmatch(rf"arn:[^:]+:access-analyzer:{re.escape(ctx.region)}:{ctx.account}"
                        rf":analyzer/{re.escape(name)}", created["arn"]), f"analyzer {created!r}"

    retyped = _fixed_name_template(name, "ACCOUNT_UNUSED_ACCESS", "one")
    preview = _pinned_change(cf, stack_id, retyped)
    assert preview == ("Modify", "True", {("Properties", "Type", "Always")}), (
        f"a Type change previews as {preview!r}"
    )

    seen = len(stack_events(cf, stack_id))
    cf.update_stack(StackName=stack_id, TemplateBody=retyped)
    status = wait_stack(cf, stack_id)
    events = stack_events(cf, stack_id)[seen:]
    rows = _rows_since(events, 0)
    assert status == "UPDATE_ROLLBACK_COMPLETE", f"Type update ended {status!r}: {rows!r}"
    pinned = [(e["ResourceStatus"], e.get("ResourceStatusReason") or "") for e in events
              if e["LogicalResourceId"] == "Pinned"]
    # The replacement is attempted, refused, and the analyzer is restored by the rollback.
    states = [state for state, _ in pinned]
    expected = ["UPDATE_IN_PROGRESS", "UPDATE_FAILED", "UPDATE_COMPLETE", "DELETE_COMPLETE"]
    assert states == expected, f"the analyzer's update rows {pinned!r}"
    # The replacement's create reuses the kept name: the handler answers AlreadyExists, not a
    # refusal of the new Type.
    m = _HANDLER_CODE.match(pinned[1][1])
    assert m is not None and m["code"] == "AlreadyExists", (
        f"the analyzer failed for another cause: {pinned[1][1]!r}"
    )

    # Effect absent: the same analyzer, same ARN and creation time, still of type ACCOUNT.
    kept = aa.get_analyzer(analyzerName=name)["analyzer"]
    got = (kept["arn"], kept["type"], kept["createdAt"])
    assert got == (created["arn"], "ACCOUNT", created["createdAt"]), f"after rollback {kept!r}"
    unused = [a["name"] for a in paginate(aa, "list_analyzers", "analyzers",
                                          type="ACCOUNT_UNUSED_ACCESS") if a["name"] == name]
    assert unused == [], f"an unused access analyzer took the name: {unused!r}"

    # Control: the same stack accepts an update that needs no replacement.
    cf.update_stack(StackName=stack_id, TemplateBody=_fixed_name_template(name, "ACCOUNT", "two"))
    status = wait_stack(cf, stack_id)
    assert status == "UPDATE_COMPLETE", (
        f"tag update ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    note = until(lambda: _note(aa, created["arn"]), lambda v: v == "two")
    assert note == "two", f"tag after the in-place update {note!r}"
    same = aa.get_analyzer(analyzerName=name)["analyzer"]
    assert (same["arn"], same["type"]) == (created["arn"], "ACCOUNT"), f"after control {same!r}"

    delete_stack(cf, stack_id)
    until_raises(lambda: aa.get_analyzer(analyzerName=name))
    expect_error(lambda: aa.get_analyzer(analyzerName=name), *_NOT_THERE)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
