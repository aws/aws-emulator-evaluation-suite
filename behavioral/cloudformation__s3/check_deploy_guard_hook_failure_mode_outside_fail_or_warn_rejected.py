"""deploy-guard-hook-failure-mode-outside-fail-or-warn-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-guard-hook-failure-mode-outside-fail-or-warn-rejected"
GROUP = "deploy"
SERVICES = ["cloudformation", "s3"]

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








def stack_events(cf, stack_id):
    """Every DescribeStackEvents row of the stack, oldest first."""
    return paginate(cf, "describe_stack_events", "StackEvents", StackName=stack_id)[::-1]




def _expect_error(fn, expected, undo=None):
    """Assert ``fn()`` raises exactly the ``expected`` ``(code, message)`` pair.

    On an unexpected success ``undo(result)`` registers the cleanup before the failure is raised.
    """
    try:
        result = fn()
    except ClientError as exc:
        got = (exc.response["Error"].get("Code"), exc.response["Error"].get("Message"))
        assert got == expected, f"expected {expected!r}, got {got!r}"
        return
    if undo is not None:
        undo(result)
    raise AssertionError(f"expected {expected!r} but the call succeeded: {result!r}")


# ---- Check-specific ----

_HOOK_TYPE = "AWS::CloudFormation::GuardHook"
_UUID = "[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"
_RULES = b"rule bucket_versioning_declared when Resources exists {\n    Resources exists\n}\n"


def _hook_template(alias, role_arn, rules_uri, failure_mode):
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {"Hook": {"Type": _HOOK_TYPE, "Properties": {
            "Alias": alias,
            "ExecutionRole": role_arn,
            "RuleLocation": {"Uri": rules_uri},
            "HookStatus": "DISABLED",
            "TargetOperations": ["STACK"],
            "FailureMode": failure_mode,
        }}},
    })


def _review_change_set(ctx, cf, stack_name, template, timeout_s=180.0):
    """A CREATE change set that is never executed, polled to CREATE_COMPLETE or FAILED.

    The stack it opens is deleted in cleanup, registered before the call.
    """
    created = {}
    ctx.on_cleanup(lambda: created.get("StackId") and delete_stack(cf, created["StackId"]))
    resp = cf.create_change_set(
        StackName=stack_name, ChangeSetName="review", ChangeSetType="CREATE",
        TemplateBody=template, Tags=[{"Key": "sim2real", "Value": stack_name}],
    )
    created["StackId"] = resp["StackId"]
    arn_head = rf"arn:aws[-a-z]*:cloudformation:{re.escape(ctx.region)}:{ctx.account}"
    shapes = (
        bool(re.fullmatch(rf"{arn_head}:stack/{re.escape(stack_name)}/{_UUID}", resp["StackId"])),
        bool(re.fullmatch(rf"{arn_head}:changeSet/review/{_UUID}", resp["Id"])),
    )
    assert shapes == (True, True), f"CreateChangeSet (StackId, Id) match their ARN shapes: {shapes}"
    deadline = time.monotonic() + timeout_s
    while True:
        change_set = cf.describe_change_set(ChangeSetName=resp["Id"])
        if change_set["Status"] in ("CREATE_COMPLETE", "FAILED"):
            return change_set
        if time.monotonic() > deadline:
            raise AssertionError(f"change set for {stack_name} still {change_set['Status']!r}")
        time.sleep(2)


def _validation_rows(cf, change_set_id):
    """Sorted ``(logical id, type, ValidationName, Status, FailureMode, Path)`` of the change set."""
    return sorted(
        (e.get("LogicalResourceId"), e.get("ResourceType"), e.get("ValidationName"),
         e.get("ValidationStatus"), e.get("ValidationFailureMode"), e.get("ValidationPath"))
        for e in paginate(cf, "describe_events", "OperationEvents", ChangeSetName=change_set_id)
        if e.get("EventType") == "VALIDATION_ERROR"
    )


def _planned(change_set):
    return [(c["ResourceChange"]["Action"], c["ResourceChange"]["LogicalResourceId"],
             c["ResourceChange"]["ResourceType"]) for c in change_set.get("Changes", [])]


@tags("axis:rejection", "cap:c3", "concern:deploy", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A Guard Hook FailureMode outside FAIL and WARN fails the change set's property validation.

    Lower-case "fail" and "BLOCK" both fail it; the FAIL and WARN twins, rules in S3, pass it.
    """
    cf = ctx.client("cloudformation")
    s3 = ctx.client("s3")
    base = ctx.unique_name("sim2real-xsvc-cfnguard-")
    alias = "Private::Guard::S2r" + base.rsplit("-", 1)[1]
    role_arn = f"arn:aws:iam::{ctx.account}:role/{base}-exec"

    bucket = base.lower()
    create_kw = {} if ctx.region == "us-east-1" else {
        "CreateBucketConfiguration": {"LocationConstraint": ctx.region}}
    s3.create_bucket(Bucket=bucket, **create_kw)
    ctx.on_cleanup(lambda: s3.delete_bucket(Bucket=bucket))
    s3.put_object(Bucket=bucket, Key="rules/stack.guard", Body=_RULES)
    ctx.on_cleanup(lambda: s3.delete_object(Bucket=bucket, Key="rules/stack.guard"))
    stored = s3.get_object(Bucket=bucket, Key="rules/stack.guard")["Body"].read()
    assert stored == _RULES, f"rule file reads back {stored!r}"
    rules_uri = f"s3://{bucket}/rules/stack.guard"
    planned = [("Add", "Hook", _HOOK_TYPE)]

    # Controls: each documented value passes validation and plans the hook.
    for mode in ("FAIL", "WARN"):
        ok = _review_change_set(ctx, cf, f"{base}-{mode.lower()}",
                                _hook_template(alias, role_arn, rules_uri, mode))
        got = (ok["Status"], ok["ExecutionStatus"], _planned(ok), _validation_rows(cf, ok["ChangeSetId"]))
        assert got == ("CREATE_COMPLETE", "AVAILABLE", planned, []), (
            f"FailureMode {mode!r} change set: {got!r}"
        )

    # The breaks: the documented value in lower case, and a value outside the set.
    want = [("Hook", _HOOK_TYPE, "PROPERTY_VALIDATION", "FAILED", "FAIL",
             "/Resources/Hook/Properties/FailureMode")]
    for suffix, mode in (("lower", "fail"), ("block", "BLOCK")):
        bad = _review_change_set(ctx, cf, f"{base}-{suffix}",
                                 _hook_template(alias, role_arn, rules_uri, mode))
        got = (bad["Status"], bad["ExecutionStatus"], _validation_rows(cf, bad["ChangeSetId"]))
        assert got == ("FAILED", "UNAVAILABLE", want), (
            f"FailureMode {mode!r} change set: {got!r}, expected ('FAILED', 'UNAVAILABLE', {want!r})"
        )

    # No hook exists under the alias any of the templates named.
    _expect_error(lambda: cf.describe_type(Type="HOOK", TypeName=alias),
                  ("TypeNotFoundException", f"The type '{alias}' cannot be found."))


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
