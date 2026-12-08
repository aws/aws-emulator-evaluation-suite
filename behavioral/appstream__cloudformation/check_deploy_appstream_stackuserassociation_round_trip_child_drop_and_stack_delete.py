"""deploy-appstream-stackuserassociation-round-trip-child-drop-and-stack-delete."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-appstream-stackuserassociation-round-trip-child-drop-and-stack-delete"
GROUP = "deploy"
SERVICES = ["appstream", "cloudformation"]

# ---- CloudFormation helpers ----

_TERMINAL = frozenset({
    "CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED",
    "DELETE_COMPLETE", "DELETE_FAILED", "UPDATE_COMPLETE", "UPDATE_ROLLBACK_COMPLETE",
    "UPDATE_FAILED", "UPDATE_ROLLBACK_FAILED", "IMPORT_COMPLETE", "IMPORT_ROLLBACK_COMPLETE",
    "IMPORT_ROLLBACK_FAILED",
})
_DELETE_BUDGET_S = 600.0  # per stack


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


def expect_error(fn, code, message, undo=None, mask=None):
    """Assert ``fn()`` raises exactly ``(code, message)``, each ``mask`` key shown as its value.

    Masking keeps run-specific names and the account out of the expected text; a success raises.
    """
    try:
        result = fn()
    except ClientError as exc:
        text = exc.response["Error"].get("Message") or ""
        for value in sorted(mask or {}, key=len, reverse=True):
            text = text.replace(value, mask[value])
        got = (exc.response["Error"].get("Code"), text)
        assert got == (code, message), f"expected {(code, message)!r}, got {got!r}"
        return
    if undo is not None:
        undo(result)
    raise AssertionError(f"expected {code} but the call succeeded: {result!r}")


# ---- Check-specific: the template, then run(). ----


def _template(stack_name, user_name, with_association=True):
    """An AppStream stack, a user-pool user with no welcome email and, optionally, their link."""
    resources = {
        "Stack": {"Type": "AWS::AppStream::Stack", "Properties": {
            "Name": stack_name, "Description": "user association target",
        }},
        "Person": {"Type": "AWS::AppStream::User", "Properties": {
            "UserName": user_name, "AuthenticationType": "USERPOOL",
            "FirstName": "Mary", "LastName": "Major", "MessageAction": "SUPPRESS",
        }},
    }
    if with_association:
        resources["Link"] = {
            "Type": "AWS::AppStream::StackUserAssociation",
            "DependsOn": ["Person"],
            "Properties": {"StackName": {"Ref": "Stack"}, "UserName": user_name,
                           "AuthenticationType": "USERPOOL", "SendEmailNotification": False},
        }
    return json.dumps({"AWSTemplateFormatVersion": "2010-09-09", "Resources": resources,
                       "Outputs": {"StackRef": {"Value": {"Ref": "Stack"}}}})


def _links_of_stack(appstream, stack_name):
    """Every association DescribeUserStackAssociations lists for the stack, across pages."""
    rows, kwargs = [], {"StackName": stack_name}
    while True:
        page = appstream.describe_user_stack_associations(**kwargs)
        rows += page.get("UserStackAssociations", [])
        if not page.get("NextToken"):
            return rows
        kwargs = {"StackName": stack_name, "NextToken": page["NextToken"]}


def _links_of_user(appstream, user_name):
    rows, kwargs = [], {"UserName": user_name, "AuthenticationType": "USERPOOL"}
    while True:
        page = appstream.describe_user_stack_associations(**kwargs)
        rows += page.get("UserStackAssociations", [])
        if not page.get("NextToken"):
            return rows
        kwargs["NextToken"] = page["NextToken"]


def _pool_user_names(appstream):
    names, kwargs = [], {"AuthenticationType": "USERPOOL"}
    while True:
        page = appstream.describe_users(**kwargs)
        names += [u["UserName"] for u in page.get("Users", [])]
        if not page.get("NextToken"):
            return names
        kwargs["NextToken"] = page["NextToken"]


@tags("axis:happy-path", "cap:c1", "concern:deploy", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A CloudFormation StackUserAssociation links the user-pool user to the stack in AppStream.

    An update dropping only the association unlinks them while both still exist; deleting the stack
    removes the stack and the user.
    """
    cf = ctx.client("cloudformation")
    appstream = ctx.client("appstream")
    cfn_stack = ctx.unique_name("sim2real-xsvc-asua-")
    as_stack = ctx.unique_name("sim2real-xsvc-asua-st-")
    user = f"{ctx.unique_name('sim2real-xsvc-asua-')}@example.com"

    stack_id = create_stack(ctx, cf, cfn_stack, _template(as_stack, user))
    status = wait_stack(cf, stack_id)
    assert status == "CREATE_COMPLETE", (
        f"stack ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    assert stack_outputs(cf, stack_id)["StackRef"] == as_stack, "Stack Ref is not its Name"

    want = [{"StackName": as_stack, "UserName": user, "AuthenticationType": "USERPOOL"}]
    by_stack = until(lambda: _links_of_stack(appstream, as_stack), bool)
    got = [{k: a.get(k) for k in ("StackName", "UserName", "AuthenticationType")} for a in by_stack]
    assert got == want, f"associations of the stack {got!r}, expected {want!r}"
    by_user = until(lambda: _links_of_user(appstream, user), bool)
    got = [{k: a.get(k) for k in ("StackName", "UserName", "AuthenticationType")} for a in by_user]
    assert got == want, f"associations of the user {got!r}, expected {want!r}"

    # Child before parent: dropping only the association unlinks, while stack and user remain.
    cf.update_stack(StackName=stack_id, TemplateBody=_template(as_stack, user, False))
    status = wait_stack(cf, stack_id)
    assert status == "UPDATE_COMPLETE", f"association-dropping update ended {status!r}"
    left = until(lambda: _links_of_stack(appstream, as_stack), lambda rows: rows == [])
    assert left == [], f"stack still lists associations {left!r}"
    still = appstream.describe_stacks(Names=[as_stack])["Stacks"]
    assert [s["Name"] for s in still] == [as_stack], f"stack after unlink {still!r}"
    assert user in _pool_user_names(appstream), "user vanished when only the association was dropped"

    delete_stack(cf, stack_id)
    gone = ("ResourceNotFoundException",
            "The stack <stack> for account <account> does not exist.")
    until_raises(lambda: appstream.describe_stacks(Names=[as_stack]))
    expect_error(lambda: appstream.describe_stacks(Names=[as_stack]), *gone,
                 mask={as_stack: "<stack>", ctx.account: "<account>"})
    users = until(lambda: _pool_user_names(appstream), lambda names: user not in names)
    assert user not in users, "the stack's user-pool user outlived the stack"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
