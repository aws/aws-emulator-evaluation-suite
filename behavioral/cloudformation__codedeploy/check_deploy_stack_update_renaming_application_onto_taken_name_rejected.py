"""deploy-stack-update-renaming-application-onto-taken-name-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-stack-update-renaming-application-onto-taken-name-rejected"
GROUP = "deploy"
SERVICES = ["cloudformation", "codedeploy"]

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


def _refusal(fn):
    """``(code, message)`` of the ClientError ``fn()`` raises; a success fails the check."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"].get("Code"), exc.response["Error"].get("Message")
    raise AssertionError(f"expected a refusal but the call succeeded: {result!r}")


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


def failed_reason(events, logical_id, status="CREATE_FAILED"):
    """The reason on the single ``status`` row of ``logical_id``: never an *_IN_PROGRESS row."""
    rows = [e.get("ResourceStatusReason") for e in events
            if e["LogicalResourceId"] == logical_id and e["ResourceStatus"] == status]
    assert len(rows) == 1, f"expected one {status} row for {logical_id}, got {rows!r}"
    return rows[0]


def handler_reason(reason, account, *names):
    """``(masked message, HandlerErrorCode)`` of a registry-handler reason; compare with ==."""
    m = _HANDLER_REASON.match(reason or "")
    assert m is not None, f"not a resource-handler failure reason: {reason!r}"
    return masked(m["message"], account, *names), m["code"]


# ---- Check-specific ----


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises, except on ``not_found``."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _template(name):
    """One named Server-platform application; a new name replaces it."""
    return json.dumps({"AWSTemplateFormatVersion": "2010-09-09", "Resources": {
        "App": {"Type": "AWS::CodeDeploy::Application", "Properties": {
            "ApplicationName": name, "ComputePlatform": "Server"}},
    }})


def _physical_id(cf, stack_id):
    return cf.describe_stack_resource(
        StackName=stack_id, LogicalResourceId="App")["StackResourceDetail"]["PhysicalResourceId"]


def _absent(cd, name):
    got = _refusal(lambda: cd.get_application(applicationName=name))
    want = ("ApplicationDoesNotExistException", f"No application found for name: {name}")
    assert got == want, f"expected {want!r}, got {got!r}"


@tags("axis:rejection", "cap:c3", "concern:deploy", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """An update renaming a stack's CodeDeploy application onto a taken name is rolled back.

    Both applications survive unchanged; once the name is free the identical update replaces it.

    Reference: https://docs.aws.amazon.com/AWSCloudFormation/latest/UserGuide/validate-stack-deployments.html
    """
    cf = ctx.client("cloudformation")
    cd = ctx.client("codedeploy")
    first = ctx.unique_name("sim2real-xsvc-cdren-first-")
    taken = ctx.unique_name("sim2real-xsvc-cdren-taken-")

    stack_id = create_stack(ctx, cf, ctx.unique_name("sim2real-xsvc-cdren-"), _template(first))
    status = wait_stack(cf, stack_id)
    assert status == "CREATE_COMPLETE", (
        f"stack ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    original = cd.get_application(applicationName=first)["application"]
    assert _physical_id(cf, stack_id) == first, "the stack's application is not the one it named"

    cd.create_application(applicationName=taken, computePlatform="Server",
                          tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_teardown(lambda: cd.delete_application(applicationName=taken)))
    held = cd.get_application(applicationName=taken)["application"]

    events_before = len(stack_events(cf, stack_id))
    cf.update_stack(StackName=stack_id, TemplateBody=_template(taken))
    status = wait_stack(cf, stack_id)
    rows = [(r[0], r[1], r[2], r[3], masked(r[4] or "", ctx.account, taken), r[5])
            for r in validation_rows(cf, stack_id)]
    fresh = stack_events(cf, stack_id)[events_before:]
    assert status == "UPDATE_ROLLBACK_COMPLETE", f"update onto a taken name ended {status!r}"
    # Replacement on update is not caught by name-conflict validation: the handler refuses it.
    assert rows == [], f"validation rows {rows!r}, expected none on this update"
    got = handler_reason(failed_reason(fresh, "App", "UPDATE_FAILED"), ctx.account, taken)
    want = ("Resource of type 'AWS::CodeDeploy::Application' with identifier '<name>' "
            "already exists.", "AlreadyExists")
    assert got == want, f"handler reason {got!r}, expected {want!r}"

    # Rollback changed nothing: the stack owns its first application; the taken one is as it was.
    assert _physical_id(cf, stack_id) == first, "the refused update moved the stack's application"
    assert cd.get_application(applicationName=first)["application"] == original, (
        "the stack's application changed under a refused update"
    )
    assert cd.get_application(applicationName=taken)["application"] == held, (
        "the application holding the name changed under a refused update"
    )

    # Restore: free the name, and the identical update replaces the application.
    cd.delete_application(applicationName=taken)
    _absent(cd, taken)
    cf.update_stack(StackName=stack_id, TemplateBody=_template(taken))
    status = wait_stack(cf, stack_id)
    assert status == "UPDATE_COMPLETE", (
        f"identical update after the name was freed ended {status!r}: "
        f"{decisive_rows(stack_events(cf, stack_id))!r}"
    )
    assert _physical_id(cf, stack_id) == taken, "the stack does not own the renamed application"
    platform = cd.get_application(applicationName=taken)["application"]["computePlatform"]
    assert platform == "Server", f"renamed application reads platform {platform!r}"
    _absent(cd, first)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
