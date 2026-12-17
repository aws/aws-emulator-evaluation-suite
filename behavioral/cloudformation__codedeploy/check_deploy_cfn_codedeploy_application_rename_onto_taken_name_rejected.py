"""deploy-cfn-codedeploy-application-rename-onto-taken-name-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-cfn-codedeploy-application-rename-onto-taken-name-rejected"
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


_UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")


def _template(app_name):
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {"App": {"Type": "AWS::CodeDeploy::Application", "Properties": {
            "ApplicationName": app_name, "ComputePlatform": "Server",
        }}},
        "Outputs": {"AppRef": {"Value": {"Ref": "App"}}},
    })


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _gone(name):
    """The refusal GetApplication gives for a name no application holds."""
    return "ApplicationDoesNotExistException", f"No application found for name: {name}"


@tags("axis:rejection", "cap:c1", "concern:deploy", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Renaming a stack's application onto a name another application holds fails and rolls back.

    Both applications keep their ids and platforms; once the name is free the same update replaces it.
    Reference: https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-codedeploy-application.html
    """
    cf = ctx.client("cloudformation")
    cd = ctx.client("codedeploy")
    stack = ctx.unique_name("sim2real-cfncd-tk-")
    held = ctx.unique_name("sim2real-cfncd-tk-own-")
    taken = ctx.unique_name("sim2real-cfncd-tk-other-")

    outside = cd.create_application(applicationName=taken, computePlatform="Lambda",
                                    tags=[{"Key": "sim2real", "Value": taken}])
    ctx.on_cleanup(_teardown(lambda: cd.delete_application(applicationName=taken),
                             "ApplicationDoesNotExistException"))
    outside_id = outside["applicationId"]
    assert _UUID.fullmatch(outside_id), f"CreateApplication id is not a UUID: {outside_id!r}"

    stack_id = create_stack(ctx, cf, stack, _template(held))
    status = wait_stack(cf, stack_id)
    assert status == "CREATE_COMPLETE", (
        f"stack ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    held_id = cd.get_application(applicationName=held)["application"]["applicationId"]
    assert _UUID.fullmatch(held_id), f"the stack's application id is not a UUID: {held_id!r}"

    cf.update_stack(StackName=stack_id, TemplateBody=_template(taken))
    status = wait_stack(cf, stack_id)
    assert status == "UPDATE_ROLLBACK_COMPLETE", f"rename onto a taken name ended {status!r}"
    failed = [e.get("ResourceStatusReason") or "" for e in stack_events(cf, stack_id)
              if e["LogicalResourceId"] == "App" and e["ResourceStatus"] == "UPDATE_FAILED"]
    assert len(failed) == 1, f"expected one UPDATE_FAILED row for App, got {len(failed)}"
    head = ('Resource handler returned message: "Resource of type '
            f"'AWS::CodeDeploy::Application' with identifier '{taken}' already exists.\" "
            "(RequestToken: ")
    tail = ", HandlerErrorCode: AlreadyExists)"
    reason = failed[0]
    assert reason.startswith(head) and reason.endswith(tail), f"UPDATE_FAILED reason {reason!r}"
    token = reason[len(head):-len(tail)]
    assert _UUID.fullmatch(token), f"the reason's request token is not a UUID: {token!r}"

    # Nothing moved: the stack still owns its application and the other one is untouched.
    assert stack_outputs(cf, stack_id)["AppRef"] == held, "Ref moved off the original name"
    after_held = cd.get_application(applicationName=held)["application"]
    got = (after_held["applicationId"] == held_id, after_held["computePlatform"])
    assert got == (True, "Server"), f"the stack's application changed: same id, platform {got!r}"
    after_other = cd.get_application(applicationName=taken)["application"]
    got = (after_other["applicationId"] == outside_id, after_other["computePlatform"])
    assert got == (True, "Lambda"), f"the other application was changed: same id, platform {got!r}"

    # Free the name; the identical update now replaces the stack's application.
    cd.delete_application(applicationName=taken)
    until_raises(lambda: cd.get_application(applicationName=taken))
    cf.update_stack(StackName=stack_id, TemplateBody=_template(taken))
    status = wait_stack(cf, stack_id)
    assert status == "UPDATE_COMPLETE", f"rename onto the freed name ended {status!r}"
    now = cd.get_application(applicationName=taken)["application"]
    assert now["computePlatform"] == "Server", f"renamed application platform {now!r}"
    assert _UUID.fullmatch(now["applicationId"]), f"renamed application id {now['applicationId']!r}"
    assert now["applicationId"] not in (held_id, outside_id), "the rename reused an old id"
    until_raises(lambda: cd.get_application(applicationName=held))
    expect_error(lambda: cd.get_application(applicationName=held), *_gone(held))
    delete_stack(cf, stack_id)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
