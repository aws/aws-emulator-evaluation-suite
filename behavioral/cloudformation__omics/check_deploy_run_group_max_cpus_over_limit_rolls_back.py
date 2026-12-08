"""deploy-run-group-max-cpus-over-limit-rolls-back."""
from __future__ import annotations

import json
import time

from behavioral_harness import tags

CHECK = "deploy-run-group-max-cpus-over-limit-rolls-back"
GROUP = "deploy"
SERVICES = ["cloudformation", "omics"]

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


def failed_reason(events, logical_id, status="CREATE_FAILED"):
    """The reason on the single ``status`` row of ``logical_id``: never an *_IN_PROGRESS row."""
    rows = [e.get("ResourceStatusReason") for e in events
            if e["LogicalResourceId"] == logical_id and e["ResourceStatus"] == status]
    assert len(rows) == 1, f"expected one {status} row for {logical_id}, got {rows!r}"
    return rows[0]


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


# ---- Run group template and run() ----

_CPU_CEILING = 100000
_STACK_REASON = (
    "Validation failed with 1 error(s). Call DescribeEvents to retrieve the full list of issues "
    "with resource and property details, resolve each error, then retry the operation."
)


def _group_template(group_name, max_cpus):
    """One AWS::Omics::RunGroup whose only varying property is MaxCpus."""
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {"CpuCappedGroup": {"Type": "AWS::Omics::RunGroup", "Properties": {
            "Name": group_name,
            "MaxCpus": max_cpus,
            "MaxRuns": 3,
            "MaxDuration": 120,
        }}},
        "Outputs": {
            "GroupId": {"Value": {"Ref": "CpuCappedGroup"}},
            "GroupArn": {"Value": {"Fn::GetAtt": ["CpuCappedGroup", "Arn"]}},
        },
    })


def _groups_named(omics, group_name):
    """Ids of every run group ListRunGroups returns under exactly ``group_name``."""
    return sorted(g["id"] for g in paginate(omics, "list_run_groups", "items", name=group_name)
                  if g["name"] == group_name)


@tags("axis:rejection", "cap:c2", "concern:deploy", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A RunGroup template with MaxCpus one past 100000 rolls back and leaves no HealthOmics group.

    The same template at exactly 100000 deploys, and HealthOmics reports that ceiling on the group.
    """
    cf = ctx.client("cloudformation")
    omics = ctx.client("omics")
    ok_group = ctx.unique_name("sim2real-cfnomics-cpu-ok-")
    over_group = ctx.unique_name("sim2real-cfnomics-cpu-over-")

    # Control: the documented maximum itself is accepted and lands on the HealthOmics group.
    ok_id = create_stack(ctx, cf, ctx.unique_name("sim2real-cfnomics-cpuok-"),
                         _group_template(ok_group, _CPU_CEILING))
    status = wait_stack(cf, ok_id)
    assert status == "CREATE_COMPLETE", (
        f"control stack ended {status!r}: {decisive_rows(stack_events(cf, ok_id))!r}"
    )
    out = stack_outputs(cf, ok_id)
    listed = until(lambda: _groups_named(omics, ok_group), bool)
    assert listed == [out["GroupId"]], f"ListRunGroups ids {listed!r}, Ref {out['GroupId']!r}"
    group = omics.get_run_group(id=listed[0])
    got = (group["arn"], group["name"], group["maxCpus"], group["maxRuns"], group["maxDuration"])
    want = (out["GroupArn"], ok_group, _CPU_CEILING, 3, 120)
    assert got == want, f"control run group reads {got!r}, expected {want!r}"

    # One past the maximum: only MaxCpus differs from the control template.
    over_stack = ctx.unique_name("sim2real-cfnomics-cpuover-")
    over_id = create_stack(ctx, cf, over_stack, _group_template(over_group, _CPU_CEILING + 1))
    status = wait_stack(cf, over_id)
    assert status == "ROLLBACK_COMPLETE", f"over-limit stack ended {status!r}"
    rows = validation_rows(cf, over_id)
    want_rows = [("CpuCappedGroup", "PROPERTY_VALIDATION", "FAILED", "FAIL",
                  f"#/MaxCpus: {_CPU_CEILING + 1} is not less or equal to {_CPU_CEILING}",
                  "/Resources/CpuCappedGroup/Properties/MaxCpus")]
    assert rows == want_rows, f"validation rows {rows!r}, expected {want_rows!r}"
    events = stack_events(cf, over_id)
    decided = decisive_rows(events)
    assert decided == [(over_stack, "CREATE_FAILED"), (over_stack, "ROLLBACK_COMPLETE")], (
        f"over-limit stack decided {decided!r}; the run group must never be attempted"
    )
    reason = failed_reason(events, over_stack)
    assert reason == _STACK_REASON, f"stack failure reason {reason!r}"

    # Rolled back before any create: HealthOmics holds no group under the refused name.
    stray = _groups_named(omics, over_group)
    assert stray == [], f"ListRunGroups returns {len(stray)} group(s) for the refused template"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
