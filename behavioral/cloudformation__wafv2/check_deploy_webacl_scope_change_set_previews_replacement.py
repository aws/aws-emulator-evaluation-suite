"""deploy-webacl-scope-change-set-previews-replacement."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-webacl-scope-change-set-previews-replacement"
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


def _scoped_acl(acl_name, scope, description, metric):
    """A web ACL with no rules that allows by default, at ``scope``."""
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {"Acl": {"Type": "AWS::WAFv2::WebACL", "Properties": {
            "Name": acl_name,
            "Scope": scope,
            "Description": description,
            "DefaultAction": {"Block": {}},
            "VisibilityConfig": {"SampledRequestsEnabled": False,
                                 "CloudWatchMetricsEnabled": False, "MetricName": metric},
        }}},
        "Outputs": {
            "AclRef": {"Value": {"Ref": "Acl"}},
            "AclId": {"Value": {"Fn::GetAtt": ["Acl", "Id"]}},
        },
    })


def _plan(ctx, cf, stack_id, label, template, timeout_s=180.0):
    """CreateChangeSet (UPDATE) on the stack and wait it out; return the described change set."""
    change_set_id = cf.create_change_set(
        StackName=stack_id, ChangeSetName=label, ChangeSetType="UPDATE", TemplateBody=template,
    )["Id"]
    ctx.on_cleanup(lambda cs=change_set_id: _drop_change_set(cf, cs))
    deadline = time.monotonic() + timeout_s
    while True:
        described = cf.describe_change_set(ChangeSetName=change_set_id)
        if described["Status"] in ("CREATE_COMPLETE", "FAILED"):
            return described
        if time.monotonic() > deadline:
            raise AssertionError(f"change set {label} still {described['Status']!r}")
        time.sleep(2)


def _drop_change_set(cf, change_set_id):
    """DeleteChangeSet unless it is gone (ChangeSetNotFound) or executed, which the stack owns."""
    try:
        if cf.describe_change_set(ChangeSetName=change_set_id)["ExecutionStatus"] == (
                "EXECUTE_COMPLETE"):
            return
        cf.delete_change_set(ChangeSetName=change_set_id)
    except ClientError as exc:
        if exc.response["Error"].get("Code") != "ChangeSetNotFound":
            raise


def _resource_plan(described):
    """(logical id, action, replacement, sorted (property, RequiresRecreation, Evaluation))."""
    return [
        (c["ResourceChange"]["LogicalResourceId"], c["ResourceChange"]["Action"],
         c["ResourceChange"].get("Replacement"),
         sorted((d["Target"].get("Name"), d["Target"].get("RequiresRecreation"),
                 d.get("Evaluation")) for d in c["ResourceChange"].get("Details", [])))
        for c in described.get("Changes", []) if c.get("Type") == "Resource"
    ]


@tags("axis:happy-path", "cap:c1", "concern:deploy", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A change set moving a WebACL's create-only Scope plans a replacement, a Description edit an
    in-place modify; planning changes nothing in WAFv2 and the executed edit keeps the ACL's Id.

    Reference: https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-wafv2-webacl.html
    """
    cf = ctx.client("cloudformation")
    wafv2 = ctx.client("wafv2")
    stack = ctx.unique_name("sim2real-xsvc-aclscope-")
    acl_name = ctx.unique_name("sim2real-xsvc-aclscope-acl-")
    metric = ctx.unique_name("aclscope")

    stack_id = create_stack(ctx, cf, stack,
                            _scoped_acl(acl_name, "REGIONAL", "scope preview one", metric))
    status = wait_stack(cf, stack_id)
    assert status == "CREATE_COMPLETE", (
        f"stack ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    out = stack_outputs(cf, stack_id)
    assert out["AclRef"] == f"{acl_name}|{out['AclId']}|REGIONAL", f"Ref {out['AclRef']!r}"
    start = wafv2.get_web_acl(Name=acl_name, Scope="REGIONAL", Id=out["AclId"])

    scope_plan = _plan(ctx, cf, stack_id, "scope-move",
                       _scoped_acl(acl_name, "CLOUDFRONT", "scope preview one", metric))
    assert scope_plan["Status"] == "CREATE_COMPLETE", (
        f"scope change set {scope_plan['Status']!r}: {scope_plan.get('StatusReason')!r}"
    )
    got = _resource_plan(scope_plan)
    assert got == [("Acl", "Modify", "True", [("Scope", "Always", "Static")])], (
        f"Scope change set plans {got!r}"
    )

    edit_plan = _plan(ctx, cf, stack_id, "description-edit",
                      _scoped_acl(acl_name, "REGIONAL", "scope preview two", metric))
    assert edit_plan["Status"] == "CREATE_COMPLETE", (
        f"description change set {edit_plan['Status']!r}: {edit_plan.get('StatusReason')!r}"
    )
    got = _resource_plan(edit_plan)
    assert got == [("Acl", "Modify", "False", [("Description", "Never", "Static")])], (
        f"Description change set plans {got!r}"
    )

    # Two plans exist and neither has run: the web ACL is untouched.
    unchanged = wafv2.get_web_acl(Name=acl_name, Scope="REGIONAL", Id=out["AclId"])
    assert (unchanged["LockToken"], unchanged["WebACL"]["Description"]) == (
        start["LockToken"], "scope preview one"
    ), f"planning changed the ACL: {unchanged['WebACL']['Description']!r}"

    cf.execute_change_set(ChangeSetName=edit_plan["ChangeSetId"])
    status = wait_stack(cf, stack_id)
    assert status == "UPDATE_COMPLETE", f"executed edit ended {status!r}"
    after = stack_outputs(cf, stack_id)
    assert after == out, f"an in-place edit changed Ref/Id: {after!r} from {out!r}"
    edited = until(lambda: wafv2.get_web_acl(Name=acl_name, Scope="REGIONAL", Id=out["AclId"]),
                   lambda got: got["WebACL"]["Description"] == "scope preview two")
    assert edited["WebACL"]["Description"] == "scope preview two", (
        f"executed edit reads {edited['WebACL']['Description']!r}"
    )
    assert edited["LockToken"] != start["LockToken"], "the executed edit kept the LockToken"
    rows = decisive_rows(stack_events(cf, stack_id), "Acl")
    assert ("Acl", "DELETE_COMPLETE") not in rows, f"the in-place edit deleted the ACL: {rows!r}"

    delete_stack(cf, stack_id)
    until_raises(lambda: wafv2.get_web_acl(Name=acl_name, Scope="REGIONAL", Id=out["AclId"]))
    expect_error(lambda: wafv2.get_web_acl(Name=acl_name, Scope="REGIONAL", Id=out["AclId"]),
                 *_GONE)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
