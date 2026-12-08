"""deploy-cfn-sagemaker-model-package-group-description-over-maximum-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-cfn-sagemaker-model-package-group-description-over-maximum-rejected"
GROUP = "deploy"
SERVICES = ["cloudformation", "sagemaker"]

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

_MAX_DESCRIPTION = 1024
# Early validation refuses the property before any SageMaker call is made.
_REFUSED_ROWS = [(
    "Group", "PROPERTY_VALIDATION", "FAILED", "FAIL",
    "#/ModelPackageGroupDescription: expected maxLength: 1024, actual: 1025",
    "/Resources/Group/Properties/ModelPackageGroupDescription",
)]


def _description(length):
    """A description of exactly ``length`` characters drawn from letters, digits and spaces."""
    unit = "model registry group for scoring runs 0123456789 "
    return (unit * (length // len(unit) + 1))[:length]


def _template(group, description):
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {"Group": {"Type": "AWS::SageMaker::ModelPackageGroup", "Properties": {
            "ModelPackageGroupName": group,
            "ModelPackageGroupDescription": description,
            "Tags": [{"Key": "sim2real-group", "Value": group}],
        }}},
    })


def _own_groups(sm, group):
    return [g["ModelPackageGroupName"] for g in paginate(
        sm, "list_model_package_groups", "ModelPackageGroupSummaryList", NameContains=group)
        if g["ModelPackageGroupName"] == group]


def _drop_group_contexts(sm, group_arn):
    """Delete the lineage contexts SageMaker made for a group; its delete leaves them behind."""
    for c in paginate(sm, "list_contexts", "ContextSummaries", SourceUri=group_arn):
        try:
            sm.delete_context(ContextName=c["ContextName"])
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFound":
                raise


@tags("axis:rejection", "cap:c1", "concern:deploy", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A SageMaker model package group description one past its 1024-character maximum is refused.

    The stack rolls back and SageMaker has no such group, while the same template at exactly 1024
    characters deploys and SageMaker stores the whole description.
    """
    cf = ctx.client("cloudformation")
    sm = ctx.client("sagemaker")
    good_group = ctx.unique_name("sim2real-xsvc-mpgd-ok-")
    bad_group = ctx.unique_name("sim2real-xsvc-mpgd-long-")

    # Positive control: the same template with the description at the maximum.
    at_max = _description(_MAX_DESCRIPTION)
    made = {}
    # Registered before the stack, so it runs after the stack's delete has removed the group.
    ctx.on_cleanup(lambda: made and _drop_group_contexts(sm, made["arn"]))
    good_id = create_stack(ctx, cf, ctx.unique_name("sim2real-xsvc-mpgd-okstack-"),
                           _template(good_group, at_max))
    status = wait_stack(cf, good_id)
    assert status == "CREATE_COMPLETE", (
        f"control stack ended {status!r}: {decisive_rows(stack_events(cf, good_id))!r}"
    )
    listed = until(lambda: _own_groups(sm, good_group), bool)
    assert listed == [good_group], f"control group listed as {listed!r}"
    stored = sm.describe_model_package_group(ModelPackageGroupName=good_group)
    made["arn"] = stored["ModelPackageGroupArn"]
    got = (stored["ModelPackageGroupName"], stored.get("ModelPackageGroupDescription"))
    assert got == (good_group, at_max), (
        f"control group reads name {got[0]!r} and a {len(got[1] or '')}-character description"
    )

    bad_id = create_stack(ctx, cf, ctx.unique_name("sim2real-xsvc-mpgd-longstack-"),
                          _template(bad_group, _description(_MAX_DESCRIPTION + 1)))
    status = wait_stack(cf, bad_id)
    events = stack_events(cf, bad_id)
    rows = validation_rows(cf, bad_id)
    got = (status, rows, decisive_rows(events, "Group"))
    want = ("ROLLBACK_COMPLETE", _REFUSED_ROWS, [])
    assert got == want, f"the over-long description ended {got!r}, expected {want!r}"

    # No group was created under the refused name.
    assert _own_groups(sm, bad_group) == [], "the refused group is listed"
    partition = bad_id.split(":")[1]
    bad_arn = (f"arn:{partition}:sagemaker:{ctx.region}:{ctx.account}:"
               f"model-package-group/{bad_group}")
    absent = ("ValidationException", f"ModelPackageGroup {bad_arn} does not exist.")
    expect_error(lambda: sm.describe_model_package_group(ModelPackageGroupName=bad_group), *absent)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
