"""deploy-webacl-rename-denied-by-replace-stack-policy."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-webacl-rename-denied-by-replace-stack-policy"
GROUP = "deploy"
SERVICES = ["cloudformation", "wafv2"]

# ---- CloudFormation helpers. ----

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


# ---- Check-specific: the template, then run(). ----

_GONE = ("WAFNonexistentItemException",
         "AWS WAF couldn’t perform the operation because your resource doesn’t exist.")

# Replacement of the web ACL is denied; every other update action stays allowed.
_GUARD_POLICY = json.dumps({"Statement": [
    {"Effect": "Deny", "Action": "Update:Replace", "Principal": "*",
     "Resource": "LogicalResourceId/Acl"},
    {"Effect": "Allow", "Action": "Update:*", "Principal": "*", "Resource": "*"},
]})
_OVERRIDE_POLICY = json.dumps({"Statement": [
    {"Effect": "Allow", "Action": "Update:*", "Principal": "*", "Resource": "*"},
]})


def _guarded_acl(acl_name, note, metric):
    """A REGIONAL web ACL that allows by default, its Description set to ``note``."""
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {"Acl": {"Type": "AWS::WAFv2::WebACL", "Properties": {
            "Name": acl_name,
            "Scope": "REGIONAL",
            "Description": note,
            "DefaultAction": {"Allow": {}},
            "VisibilityConfig": {"SampledRequestsEnabled": False,
                                 "CloudWatchMetricsEnabled": False, "MetricName": metric},
        }}},
        "Outputs": {"AclId": {"Value": {"Fn::GetAtt": ["Acl", "Id"]}}},
    })


def _latest_update_acl_statuses(cf, stack_id):
    """Every Acl ResourceStatus, IN_PROGRESS included, since the stack's last UPDATE_IN_PROGRESS."""
    events = stack_events(cf, stack_id)
    starts = [i for i, e in enumerate(events) if e["LogicalResourceId"] == e["StackName"]
              and e["ResourceStatus"] == "UPDATE_IN_PROGRESS"]
    assert starts, "no stack UPDATE_IN_PROGRESS event"
    return [e["ResourceStatus"] for e in events[starts[-1]:] if e["LogicalResourceId"] == "Acl"]


def _acls_named(wafv2, deadline, *names):
    """(Name, Id) of each REGIONAL web ACL in ``names``, read across every ListWebACLs page."""
    found, marker = [], None
    while True:
        kw = {"NextMarker": marker} if marker else {}
        page = wafv2.list_web_acls(Scope="REGIONAL", Limit=100, **kw)
        found += [(s["Name"], s["Id"]) for s in page.get("WebACLs", []) if s["Name"] in names]
        marker = page.get("NextMarker")
        if not marker or not page.get("WebACLs"):
            return sorted(found)
        if time.monotonic() > deadline:
            raise AssertionError("ListWebACLs pages outlasted the check's deadline")


@tags("axis:rejection", "cap:c7", "concern:deploy", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A stack policy denying Update:Replace refuses a WebACL Name change and rolls back with the
    ACL unchanged in WAFv2; an in-place Description edit passes, and the rename passes under an
    allowing StackPolicyDuringUpdateBody.

    Reference: https://docs.aws.amazon.com/AWSCloudFormation/latest/UserGuide/protect-stack-resources.html
    """
    cf = ctx.client("cloudformation")
    wafv2 = ctx.client("wafv2")
    stack = ctx.unique_name("sim2real-xsvc-aclguard-")
    first = ctx.unique_name("sim2real-xsvc-aclguard-a-")
    second = ctx.unique_name("sim2real-xsvc-aclguard-b-")
    metric = ctx.unique_name("aclguard")
    left = ctx.time_left()
    deadline = time.monotonic() + (600.0 if left is None else max(60.0, left - 120.0))

    stack_id = create_stack(ctx, cf, stack, _guarded_acl(first, "guarded one", metric),
                            StackPolicyBody=_GUARD_POLICY)
    status = wait_stack(cf, stack_id)
    assert status == "CREATE_COMPLETE", (
        f"stack ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    acl_id = stack_outputs(cf, stack_id)["AclId"]

    # Positive control: an in-place update is allowed by the same policy.
    cf.update_stack(StackName=stack_id, TemplateBody=_guarded_acl(first, "guarded two", metric))
    status = wait_stack(cf, stack_id)
    assert status == "UPDATE_COMPLETE", f"in-place edit under the policy ended {status!r}"
    edited = until(lambda: wafv2.get_web_acl(Name=first, Scope="REGIONAL", Id=acl_id)["WebACL"],
                   lambda got: got["Description"] == "guarded two")
    assert (edited["Id"], edited["Description"]) == (acl_id, "guarded two"), (
        f"in-place edit reads {(edited['Id'], edited['Description'])!r}"
    )

    # The rename needs replacement, which the policy denies.
    cf.update_stack(StackName=stack_id, TemplateBody=_guarded_acl(second, "guarded two", metric))
    status = wait_stack(cf, stack_id)
    assert status == "UPDATE_ROLLBACK_COMPLETE", f"denied rename ended {status!r}"
    # A policy denial fails the Acl before any work starts: no UPDATE_IN_PROGRESS precedes the
    # failure, and the rollback skips the untouched resource with UPDATE_COMPLETE.
    statuses = _latest_update_acl_statuses(cf, stack_id)
    assert statuses == ["UPDATE_FAILED", "UPDATE_COMPLETE"], (
        f"denied rename Acl statuses {statuses!r}"
    )
    assert stack_outputs(cf, stack_id)["AclId"] == acl_id, "the denied rename changed the Id"
    listed = until(lambda: _acls_named(wafv2, deadline, first, second), bool)
    assert listed == [(first, acl_id)], f"after the denied rename ListWebACLs holds {listed!r}"
    kept = wafv2.get_web_acl(Name=first, Scope="REGIONAL", Id=acl_id)["WebACL"]
    assert kept["Description"] == "guarded two", f"kept ACL reads {kept['Description']!r}"

    # The identical rename, with the policy overridden for this update only, replaces the ACL.
    cf.update_stack(StackName=stack_id, TemplateBody=_guarded_acl(second, "guarded two", metric),
                    StackPolicyDuringUpdateBody=_OVERRIDE_POLICY)
    status = wait_stack(cf, stack_id)
    assert status == "UPDATE_COMPLETE", f"overridden rename ended {status!r}"
    new_id = stack_outputs(cf, stack_id)["AclId"]
    assert new_id != acl_id, f"the overridden rename kept the Id {new_id!r}"
    want = [(second, new_id)]
    listed = until(lambda: _acls_named(wafv2, deadline, first, second),
                   lambda got: got == want)
    assert listed == want, f"after the overridden rename ListWebACLs holds {listed!r}"
    until_raises(lambda: wafv2.get_web_acl(Name=first, Scope="REGIONAL", Id=acl_id))
    expect_error(lambda: wafv2.get_web_acl(Name=first, Scope="REGIONAL", Id=acl_id), *_GONE)

    delete_stack(cf, stack_id)
    until_raises(lambda: wafv2.get_web_acl(Name=second, Scope="REGIONAL", Id=new_id))
    expect_error(lambda: wafv2.get_web_acl(Name=second, Scope="REGIONAL", Id=new_id), *_GONE)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
