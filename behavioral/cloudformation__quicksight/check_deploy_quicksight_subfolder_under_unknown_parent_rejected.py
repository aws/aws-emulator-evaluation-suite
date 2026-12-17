"""deploy-quicksight-subfolder-under-unknown-parent-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-quicksight-subfolder-under-unknown-parent-rejected"
GROUP = "deploy"
SERVICES = ["cloudformation", "quicksight"]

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


# ---- QuickSight subscription: used when present, else made here and cancelled at teardown. ----

_LIVE = ("ACCOUNT_CREATED", "ENABLED")
_GONE = (None, "UNSUBSCRIBED")


def _qs_state(qs, account):
    """AccountSubscriptionStatus, or None for an account that never subscribed."""
    try:
        info = qs.describe_account_subscription(AwsAccountId=account)["AccountInfo"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
        return None
    return info.get("AccountSubscriptionStatus")


def _qs_wait(qs, account, wanted, timeout_s):
    """Poll the subscription every 2 s until its status is in ``wanted``; raise past the bound."""
    deadline = time.monotonic() + timeout_s
    state = _qs_state(qs, account)
    while state not in wanted:
        if time.monotonic() > deadline:
            raise AssertionError(f"QuickSight subscription still {state!r} after {timeout_s:.0f}s")
        time.sleep(2)
        state = _qs_state(qs, account)
    return state


def _qs_cancel(qs, account, label):
    """Lift termination protection, cancel subscription ``label`` and wait for UNSUBSCRIBED."""
    state = _qs_wait(qs, account, (*_GONE, *_LIVE, "ACCOUNT_CREATION_FAILED",
                                   "UNSUBSCRIBE_IN_PROGRESS"), 600.0)
    if state in _GONE:
        return
    if state in _LIVE:
        qs.update_account_settings(AwsAccountId=account, DefaultNamespace="default",
                                   TerminationProtectionEnabled=False)
    if state != "UNSUBSCRIBE_IN_PROGRESS":
        qs.delete_account_subscription(AwsAccountId=account)
    state = _qs_wait(qs, account, _GONE, 900.0)
    assert state in _GONE, f"subscription {label!r} ended {state!r}"


def _qs_subscribed(ctx, qs):
    """Use the account's live subscription; without one, subscribe and register its cancel."""
    state = _qs_state(qs, ctx.account)
    if state in _LIVE:
        return
    if state == "UNSUBSCRIBE_IN_PROGRESS":
        _qs_wait(qs, ctx.account, _GONE, 900.0)
    label = ctx.unique_name("sim2real-cfnqs-acct-")
    qs.create_account_subscription(
        AwsAccountId=ctx.account, AccountName=label, NotificationEmail=f"{label}@example.com",
        AuthenticationMethod="IAM_ONLY", Edition="ENTERPRISE",
    )
    ctx.on_cleanup(lambda acct=ctx.account, name=label: _qs_cancel(qs, acct, name))
    state = _qs_wait(qs, ctx.account, (*_LIVE, "ACCOUNT_CREATION_FAILED"), 600.0)
    assert state in _LIVE, f"QuickSight subscription ended {state!r}"


# ---- Check-specific: the template, then run(). ----

def _parent_template(parent_id):
    return json.dumps({"AWSTemplateFormatVersion": "2010-09-09", "Resources": {
        "Parent": {"Type": "AWS::QuickSight::Folder", "Properties": {
            "AwsAccountId": {"Ref": "AWS::AccountId"},
            "FolderId": parent_id,
            "Name": "team space",
        }}}})


def _child_template(child_id, parent_arn):
    return json.dumps({"AWSTemplateFormatVersion": "2010-09-09", "Resources": {
        "Child": {"Type": "AWS::QuickSight::Folder", "Properties": {
            "AwsAccountId": {"Ref": "AWS::AccountId"},
            "FolderId": child_id,
            "Name": "drafts",
            "ParentFolderArn": parent_arn,
        }}}})


@tags("axis:rejection", "cap:c1", "concern:deploy", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A stack's QuickSight subfolder whose ParentFolderArn names no folder fails and rolls back.

    QuickSight refuses the create and no such folder exists, while the same subfolder template
    naming a folder that exists deploys under it.
    """
    cf = ctx.client("cloudformation")
    qs = ctx.client("quicksight")
    _qs_subscribed(ctx, qs)
    parent_id = ctx.unique_name("sim2real-cfnqs-par-")
    absent_id = ctx.unique_name("sim2real-cfnqs-absent-")
    good_id = ctx.unique_name("sim2real-cfnqs-good-")
    bad_id = ctx.unique_name("sim2real-cfnqs-bad-")

    parent_stack = create_stack(ctx, cf, ctx.unique_name("sim2real-cfnqs-par-stack-"),
                                _parent_template(parent_id))
    status = wait_stack(cf, parent_stack)
    assert status == "CREATE_COMPLETE", f"parent stack ended {status!r}"
    partition = parent_stack.split(":")[1]
    prefix = f"arn:{partition}:quicksight:{ctx.region}:{ctx.account}:folder"
    parent_arn = f"{prefix}/{parent_id}"

    good_stack = create_stack(ctx, cf, ctx.unique_name("sim2real-cfnqs-good-stack-"),
                              _child_template(good_id, parent_arn))
    status = wait_stack(cf, good_stack)
    assert status == "CREATE_COMPLETE", f"control stack ended {status!r}"
    good = qs.describe_folder(AwsAccountId=ctx.account, FolderId=good_id)["Folder"]
    assert good.get("FolderPath") == [parent_arn], (
        f"control subfolder path has {len(good.get('FolderPath') or [])} entries"
    )

    bad_stack = create_stack(ctx, cf, ctx.unique_name("sim2real-cfnqs-bad-stack-"),
                             _child_template(bad_id, f"{prefix}/{absent_id}"))
    status = wait_stack(cf, bad_stack)
    assert status == "ROLLBACK_COMPLETE", f"rejected stack ended {status!r}"
    rows = validation_rows(cf, bad_stack)
    assert rows == [], f"refused by early validation, not by the handler: {rows!r}"
    reason = failed_reason(stack_events(cf, bad_stack), "Child")
    got = handler_reason(reason, ctx.account, absent_id, bad_id)
    want = (f"Folder: arn:{partition}:quicksight:{ctx.region}:<account>:folder/<name> not found "
            "(Service: QuickSight, Status Code: 404, Request ID: <id>) (SDK Attempt Count: <n>)",
            "NotFound")
    assert got == want, f"handler reason {got!r}, expected {want!r}"

    expect_error(lambda: qs.describe_folder(AwsAccountId=ctx.account, FolderId=bad_id),
                 "ResourceNotFoundException", f"Folder: {prefix}/{bad_id} not found")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
