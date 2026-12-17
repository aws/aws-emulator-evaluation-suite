"""deploy-cfn-codedeploy-application-rename-replaces-and-tag-change-updates-in-place."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-cfn-codedeploy-application-rename-replaces-and-tag-change-updates-in-place"
GROUP = "deploy"
SERVICES = ["cloudformation", "codedeploy"]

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


_UUID = r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"


def _template(app_name, color):
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {"App": {"Type": "AWS::CodeDeploy::Application", "Properties": {
            "ApplicationName": app_name,
            "ComputePlatform": "Server",
            "Tags": [{"Key": "color", "Value": color}],
        }}},
        "Outputs": {"AppRef": {"Value": {"Ref": "App"}}},
    })


def _app_tags(cd, arn):
    return {t["Key"]: t["Value"] for t in cd.list_tags_for_resource(ResourceArn=arn)["Tags"]}


def _gone(name):
    """The refusal GetApplication gives for a name no application holds."""
    return "ApplicationDoesNotExistException", f"No application found for name: {name}"


@tags("axis:happy-path", "cap:c1", "concern:deploy", "concern:negative-classes",
      "concern:representation", "plane:control")
def run(ctx) -> None:
    """Renaming a stack's CodeDeploy application replaces it, while a tag edit updates it in place.

    ApplicationName is create-only: the update mints a new application id and deletes the old name.
    Reference: https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-codedeploy-application.html
    """
    cf = ctx.client("cloudformation")
    cd = ctx.client("codedeploy")
    stack = ctx.unique_name("sim2real-cfncd-rn-")
    first = ctx.unique_name("sim2real-cfncd-rn-a-")
    second = ctx.unique_name("sim2real-cfncd-rn-b-")

    stack_id = create_stack(ctx, cf, stack, _template(first, "blue"))
    status = wait_stack(cf, stack_id)
    assert status == "CREATE_COMPLETE", (
        f"stack ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    partition = stack_id.split(":")[1]
    assert stack_outputs(cf, stack_id)["AppRef"] == first, "Ref does not name the application"
    original = cd.get_application(applicationName=first)["application"]
    first_id = original["applicationId"]
    assert re.fullmatch(_UUID, first_id), f"application id {first_id!r} is not a UUID"
    assert original["computePlatform"] == "Server", f"platform {original['computePlatform']!r}"

    # A mutable property: the same application keeps its id and carries the new tag value.
    cf.update_stack(StackName=stack_id, TemplateBody=_template(first, "green"))
    status = wait_stack(cf, stack_id)
    assert status == "UPDATE_COMPLETE", f"tag update ended {status!r}"
    kept = cd.get_application(applicationName=first)["application"]["applicationId"]
    assert kept == first_id, "a tag-only update replaced the application"
    first_arn = f"arn:{partition}:codedeploy:{ctx.region}:{ctx.account}:application:{first}"
    seen = until(lambda: _app_tags(cd, first_arn), lambda t: t.get("color") == "green")
    assert seen.get("color") == "green", f"application tags after the update: {seen!r}"

    # The create-only property: a new application under the new name, the old name gone.
    cf.update_stack(StackName=stack_id, TemplateBody=_template(second, "green"))
    status = wait_stack(cf, stack_id)
    assert status == "UPDATE_COMPLETE", (
        f"rename ended {status!r}: {decisive_rows(stack_events(cf, stack_id), 'App')!r}"
    )
    assert stack_outputs(cf, stack_id)["AppRef"] == second, "Ref does not follow the rename"
    physical = cf.describe_stack_resource(StackName=stack_id, LogicalResourceId="App")[
        "StackResourceDetail"]["PhysicalResourceId"]
    assert physical == second, "the stack resource's physical id is not the new name"
    renamed = cd.get_application(applicationName=second)["application"]
    assert re.fullmatch(_UUID, renamed["applicationId"]), "new application id is not a UUID"
    assert renamed["applicationId"] != first_id, "the rename kept the original application id"
    until_raises(lambda: cd.get_application(applicationName=first))
    expect_error(lambda: cd.get_application(applicationName=first), *_gone(first))

    delete_stack(cf, stack_id)
    until_raises(lambda: cd.get_application(applicationName=second))
    expect_error(lambda: cd.get_application(applicationName=second), *_gone(second))


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
