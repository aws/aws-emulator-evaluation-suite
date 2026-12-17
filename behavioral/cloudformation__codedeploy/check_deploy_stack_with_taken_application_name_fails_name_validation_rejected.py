"""deploy-stack-with-taken-application-name-fails-name-validation-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-stack-with-taken-application-name-fails-name-validation-rejected"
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


def _template(claimed, spare):
    """Two named Server-platform applications; the stack's own tag reaches both."""
    return json.dumps({"AWSTemplateFormatVersion": "2010-09-09", "Resources": {
        "Claimed": {"Type": "AWS::CodeDeploy::Application", "Properties": {
            "ApplicationName": claimed, "ComputePlatform": "Server"}},
        "Spare": {"Type": "AWS::CodeDeploy::Application", "Properties": {
            "ApplicationName": spare, "ComputePlatform": "Server"}},
    }})


def _app_platform(cd, name):
    return cd.get_application(applicationName=name)["application"]["computePlatform"]


def _absent(cd, name):
    got = _refusal(lambda: cd.get_application(applicationName=name))
    want = ("ApplicationDoesNotExistException", f"No application found for name: {name}")
    assert got == want, f"expected {want!r}, got {got!r}"


@tags("axis:rejection", "cap:c3", "concern:deploy", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A stack naming an existing CodeDeploy application fails name-conflict validation first.

    No resource of the stack is provisioned; once the name is free the identical template deploys.

    Reference: https://docs.aws.amazon.com/AWSCloudFormation/latest/UserGuide/validate-stack-deployments.html
    """
    cf = ctx.client("cloudformation")
    cd = ctx.client("codedeploy")
    taken = ctx.unique_name("sim2real-xsvc-cdval-taken-")
    spare = ctx.unique_name("sim2real-xsvc-cdval-spare-")

    # Positive control: the same template with both names free deploys both applications.
    ok_claimed = ctx.unique_name("sim2real-xsvc-cdval-okc-")
    ok_spare = ctx.unique_name("sim2real-xsvc-cdval-oks-")
    ok_id = create_stack(ctx, cf, ctx.unique_name("sim2real-xsvc-cdval-ok-"),
                         _template(ok_claimed, ok_spare))
    status = wait_stack(cf, ok_id)
    assert status == "CREATE_COMPLETE", (
        f"control stack ended {status!r}: {decisive_rows(stack_events(cf, ok_id))!r}"
    )
    got = (_app_platform(cd, ok_claimed), _app_platform(cd, ok_spare))
    assert got == ("Server", "Server"), f"control applications read {got!r}"
    assert validation_rows(cf, ok_id) == [], f"control stack has {validation_rows(cf, ok_id)!r}"

    cd.create_application(applicationName=taken, computePlatform="Server",
                          tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_teardown(lambda: cd.delete_application(applicationName=taken)))
    before = cd.get_application(applicationName=taken)["application"]

    bad_id = create_stack(ctx, cf, ctx.unique_name("sim2real-xsvc-cdval-bad-"),
                          _template(taken, spare))
    status = wait_stack(cf, bad_id)
    rows = [(r[0], r[1], r[2], r[3], masked(r[4] or "", ctx.account, taken), r[5])
            for r in validation_rows(cf, bad_id)]
    touched = sorted({e["LogicalResourceId"] for e in stack_events(cf, bad_id)} - {
        cf.describe_stacks(StackName=bad_id)["Stacks"][0]["StackName"]})
    want_rows = [("Claimed", "NAME_CONFLICT_VALIDATION", "FAILED", "FAIL",
                  "Resource of type 'AWS::CodeDeploy::Application' with identifier '<name>' "
                  "already exists.", "/Resources/Claimed")]
    assert status == "ROLLBACK_COMPLETE", f"stack with a taken name ended {status!r}"
    assert rows == want_rows, f"validation rows {rows!r}, expected {want_rows!r}"
    # Validation stops the operation before provisioning: no resource ever got an event.
    assert touched == [], f"resources the refused stack began provisioning: {touched!r}"

    # Nothing was provisioned: the spare name never became an application, and the existing one
    # is the same application with its own tags only.
    _absent(cd, spare)
    after = cd.get_application(applicationName=taken)["application"]
    assert after == before, f"the existing application changed: {before!r} -> {after!r}"

    # Restore: free the name, and the identical template now deploys both applications.
    cd.delete_application(applicationName=taken)
    _absent(cd, taken)
    again_id = create_stack(ctx, cf, ctx.unique_name("sim2real-xsvc-cdval-again-"),
                            _template(taken, spare))
    status = wait_stack(cf, again_id)
    assert status == "CREATE_COMPLETE", (
        f"identical stack after the name was freed ended {status!r}: "
        f"{decisive_rows(stack_events(cf, again_id))!r}"
    )
    got = (_app_platform(cd, taken), _app_platform(cd, spare))
    assert got == ("Server", "Server"), f"restored applications read {got!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
