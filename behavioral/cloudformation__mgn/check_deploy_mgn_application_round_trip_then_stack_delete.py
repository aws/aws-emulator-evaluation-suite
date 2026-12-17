"""deploy-mgn-application-round-trip-then-stack-delete."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-mgn-application-round-trip-then-stack-delete"
GROUP = "deploy"
SERVICES = ["cloudformation", "mgn"]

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


def _app_template(app_name, description):
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {"MigrationApp": {"Type": "AWS::MGN::Application", "Properties": {
            "Name": app_name,
            "Description": description,
            "Tags": [{"Key": "sim2real-migration-app", "Value": app_name}],
        }}},
        "Outputs": {
            "AppRef": {"Value": {"Ref": "MigrationApp"}},
            "AppId": {"Value": {"Fn::GetAtt": ["MigrationApp", "ApplicationID"]}},
            "AppArn": {"Value": {"Fn::GetAtt": ["MigrationApp", "Arn"]}},
            "AppCreated": {"Value": {"Fn::GetAtt": ["MigrationApp", "CreationDateTime"]}},
        },
    })


def _apps_named(mgn, app_name):
    """Every application ListApplications returns under ``app_name``, across all pages."""
    return [a for a in paginate(mgn, "list_applications", "items") if a.get("name") == app_name]


def _apps_by_id(mgn, app_id):
    return paginate(mgn, "list_applications", "items", filters={"applicationIDs": [app_id]})


@tags("axis:happy-path", "cap:c3", "concern:deploy", "concern:representation", "plane:control",
      "requires:mgn-initialized")
def run(ctx) -> None:
    """A CloudFormation MGN application reads back through MGN with its name, description and tags.

    Ref and GetAtt match the listed application, a description update keeps the same application,
    and deleting the stack removes it from ListApplications.
    """
    cf = ctx.client("cloudformation")
    mgn = ctx.client("mgn")
    stack = ctx.unique_name("sim2real-cfnmgn-app-")
    app_name = ctx.unique_name("sim2real-cfnmgn-wave1-")

    stack_id = create_stack(ctx, cf, stack, _app_template(app_name, "first migration batch"))
    status = wait_stack(cf, stack_id)
    assert status == "CREATE_COMPLETE", (
        f"stack ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    out = stack_outputs(cf, stack_id)
    partition = stack_id.split(":")[1]

    # Ref against an independent, unfiltered listing found by the declared name.
    listed = until(lambda: _apps_named(mgn, app_name), bool)
    assert len(listed) == 1, f"ListApplications holds {len(listed)} applications named the same"
    app = listed[0]
    app_id = app["applicationID"]
    assert re.fullmatch(r"app-[0-9a-zA-Z]{17}", app_id), (
        f"applicationID {app_id!r} is not 'app-' and 17 alphanumerics"
    )
    want_arn = f"arn:{partition}:mgn:{ctx.region}:{ctx.account}:application/{app_id}"
    assert (out["AppRef"], out["AppArn"], app["arn"]) == (want_arn, want_arn, want_arn), (
        f"Ref {out['AppRef']!r}, GetAtt Arn {out['AppArn']!r}, listed arn {app['arn']!r}, "
        f"expected {want_arn!r}"
    )
    assert out["AppId"] == app_id, f"GetAtt ApplicationID {out['AppId']!r} != listed {app_id!r}"
    assert out["AppCreated"] == app["creationDateTime"], (
        f"GetAtt CreationDateTime {out['AppCreated']!r} != listed {app['creationDateTime']!r}"
    )
    got = {k: app.get(k) for k in ("name", "description", "isArchived")}
    assert got == {"name": app_name, "description": "first migration batch",
                   "isArchived": False}, f"listed application reads {got!r}"
    want_tags = {"sim2real": stack, "sim2real-migration-app": app_name}
    app_tags = mgn.list_tags_for_resource(resourceArn=want_arn).get("tags", {})
    assert app_tags == want_tags, f"ListTagsForResource answered {app_tags!r}"

    # An in-place update: the same application id carries the new description.
    cf.update_stack(StackName=stack_id,
                    TemplateBody=_app_template(app_name, "second migration batch"))
    status = wait_stack(cf, stack_id)
    assert status == "UPDATE_COMPLETE", f"description update ended {status!r}"
    updated = until(lambda: _apps_by_id(mgn, app_id),
                    lambda r: [a.get("description") for a in r] == ["second migration batch"])
    got = {k: updated[0].get(k) for k in ("applicationID", "name", "creationDateTime")}
    assert got == {"applicationID": app_id, "name": app_name,
                   "creationDateTime": app["creationDateTime"]}, (
        f"after the update the application reads {got!r}"
    )

    delete_stack(cf, stack_id)
    remaining = until(lambda: _apps_by_id(mgn, app_id), lambda r: r == [])
    assert remaining == [], f"ListApplications still holds the application: {remaining!r}"
    not_found = ("ResourceNotFoundException", f"Application with Id: '{app_id}' was not found")
    expect_error(
        lambda: mgn.update_application(applicationID=app_id, description="after delete"),
        *not_found,
        undo=lambda _: ctx.on_cleanup(lambda: mgn.delete_application(applicationID=app_id)),
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
