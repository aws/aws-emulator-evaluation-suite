"""deploy-quicksight-folder-and-subfolder-round-trip-then-child-and-stack-delete."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-quicksight-folder-and-subfolder-round-trip-then-child-and-stack-delete"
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


def _template(top_id, top_name, sub_id, with_sub=True):
    resources = {"Top": {"Type": "AWS::QuickSight::Folder", "Properties": {
        "AwsAccountId": {"Ref": "AWS::AccountId"},
        "FolderId": top_id,
        "Name": top_name,
        "FolderType": "SHARED",
        "Tags": [{"Key": "sim2real-folder", "Value": "top"}],
    }}}
    outputs = {
        "TopRef": {"Value": {"Ref": "Top"}},
        "TopArn": {"Value": {"Fn::GetAtt": ["Top", "Arn"]}},
    }
    if with_sub:
        resources["Sub"] = {"Type": "AWS::QuickSight::Folder", "Properties": {
            "AwsAccountId": {"Ref": "AWS::AccountId"},
            "FolderId": sub_id,
            "Name": "nested reports",
            "ParentFolderArn": {"Fn::GetAtt": ["Top", "Arn"]},
        }}
        outputs["SubArn"] = {"Value": {"Fn::GetAtt": ["Sub", "Arn"]}}
    return json.dumps({"AWSTemplateFormatVersion": "2010-09-09", "Resources": resources,
                       "Outputs": outputs})


def _listed_folder_ids(qs, account, wanted):
    """FolderIds among ``wanted`` that ListFolders reports, every page read."""
    seen, token = [], None
    while True:
        kw = {"NextToken": token} if token else {}
        page = qs.list_folders(AwsAccountId=account, MaxResults=100, **kw)
        seen += [f["FolderId"] for f in page.get("FolderSummaryList", [])
                 if f["FolderId"] in wanted]
        token = page.get("NextToken")
        if not token:
            return sorted(seen)


def _not_found(folder_arn):
    return ("ResourceNotFoundException", f"Folder: {folder_arn} not found")


@tags("axis:happy-path", "cap:c1", "concern:deploy", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A stack's QuickSight folder and its subfolder read back through QuickSight by id and ARN.

    An update renames the top folder in place and drops the subfolder, which QuickSight then
    reports absent while the top folder answers; deleting the stack removes the top folder.
    """
    cf = ctx.client("cloudformation")
    qs = ctx.client("quicksight")
    _qs_subscribed(ctx, qs)
    stack = ctx.unique_name("sim2real-cfnqs-fold-")
    top_id = ctx.unique_name("sim2real-cfnqs-top-")
    sub_id = ctx.unique_name("sim2real-cfnqs-sub-")

    stack_id = create_stack(ctx, cf, stack, _template(top_id, "quarterly reports", sub_id))
    status = wait_stack(cf, stack_id)
    assert status == "CREATE_COMPLETE", (
        f"stack ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    out = stack_outputs(cf, stack_id)
    partition = stack_id.split(":")[1]
    top_arn = f"arn:{partition}:quicksight:{ctx.region}:{ctx.account}:folder/{top_id}"
    sub_arn = f"arn:{partition}:quicksight:{ctx.region}:{ctx.account}:folder/{sub_id}"

    listed = until(lambda: _listed_folder_ids(qs, ctx.account, {top_id, sub_id}),
                   lambda ids: len(ids) == 2)
    assert listed == sorted([top_id, sub_id]), f"ListFolders found {listed!r}"
    # The Ref is the type's primary identifier, AwsAccountId and FolderId joined by "|".
    want_ref = f"{ctx.account}|{top_id}"
    assert out["TopRef"] == want_ref, f"Ref of the folder has the shape {out['TopRef'].split('|')!r}"

    top = qs.describe_folder(AwsAccountId=ctx.account, FolderId=top_id)["Folder"]
    got = {k: top.get(k) for k in ("FolderId", "Arn", "Name", "FolderType", "FolderPath")}
    want = {"FolderId": top_id, "Arn": top_arn, "Name": "quarterly reports",
            "FolderType": "SHARED", "FolderPath": []}
    assert got == want, f"top folder reads {got!r}, expected {want!r}"
    assert out["TopArn"] == top_arn, f"GetAtt Arn {out['TopArn']!r}, expected {top_arn!r}"

    sub = qs.describe_folder(AwsAccountId=ctx.account, FolderId=sub_id)["Folder"]
    got = {k: sub.get(k) for k in ("Arn", "Name", "FolderType", "FolderPath")}
    want = {"Arn": sub_arn, "Name": "nested reports", "FolderType": "SHARED",
            "FolderPath": [top_arn]}
    assert got == want, f"subfolder reads {got!r}, expected {want!r}"
    assert out["SubArn"] == sub_arn, f"GetAtt Arn {out['SubArn']!r}, expected {sub_arn!r}"

    tag_rows = qs.list_tags_for_resource(ResourceArn=top_arn).get("Tags", [])
    got_tags = {t["Key"]: t["Value"] for t in tag_rows}
    want_tags = {"sim2real-folder": "top", "sim2real": stack}
    assert got_tags == want_tags, f"top folder tags {got_tags!r}, expected {want_tags!r}"

    cf.update_stack(StackName=stack_id,
                    TemplateBody=_template(top_id, "annual reports", sub_id, with_sub=False))
    status = wait_stack(cf, stack_id)
    assert status == "UPDATE_COMPLETE", f"subfolder-dropping update ended {status!r}"
    until_raises(lambda: qs.describe_folder(AwsAccountId=ctx.account, FolderId=sub_id))
    expect_error(lambda: qs.describe_folder(AwsAccountId=ctx.account, FolderId=sub_id),
                 *_not_found(sub_arn))
    after = qs.describe_folder(AwsAccountId=ctx.account, FolderId=top_id)["Folder"]
    got = {k: after.get(k) for k in ("Arn", "Name", "CreatedTime")}
    want = {"Arn": top_arn, "Name": "annual reports", "CreatedTime": top["CreatedTime"]}
    assert got == want, f"renamed top folder reads {got!r}, expected {want!r}"

    delete_stack(cf, stack_id)
    until_raises(lambda: qs.describe_folder(AwsAccountId=ctx.account, FolderId=top_id))
    expect_error(lambda: qs.describe_folder(AwsAccountId=ctx.account, FolderId=top_id),
                 *_not_found(top_arn))
    gone = until(lambda: _listed_folder_ids(qs, ctx.account, {top_id, sub_id}),
                 lambda ids: ids == [])
    assert gone == [], f"ListFolders still lists {gone!r} after the stack delete"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
