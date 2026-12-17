"""deploy-cfn-codebuild-reportgroup-custom-named-type-change-rejected."""
from __future__ import annotations

import json
import re
import time

from behavioral_harness import tags

CHECK = "deploy-cfn-codebuild-reportgroup-custom-named-type-change-rejected"
GROUP = "deploy"
SERVICES = ["cloudformation", "codebuild"]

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


# ---- Check-specific: the template, then run(). ----


def _template(group_name: str, group_type: str) -> str:
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "Group": {
                "Type": "AWS::CodeBuild::ReportGroup",
                "Properties": {
                    "Name": group_name,
                    "Type": group_type,
                    "ExportConfig": {"ExportConfigType": "NO_EXPORT"},
                },
            },
        },
        "Outputs": {"GroupArn": {"Value": {"Fn::GetAtt": ["Group", "Arn"]}}},
    })


def _described(cb, arn: str) -> dict:
    got = cb.batch_get_report_groups(reportGroupArns=[arn])
    assert got.get("reportGroupsNotFound", []) == [] and len(got["reportGroups"]) == 1, (
        f"BatchGetReportGroups must describe exactly {arn!r}, got {got!r}"
    )
    return got["reportGroups"][0]


def _physical(cf, stack_id: str) -> str:
    return cf.describe_stack_resource(StackName=stack_id, LogicalResourceId="Group")[
        "StackResourceDetail"]["PhysicalResourceId"]


@tags("axis:rejection", "cap:c3", "concern:deploy", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A Type change on a custom-named AWS::CodeBuild::ReportGroup fails and rolls back unchanged.

    The replacement is refused as AlreadyExists for the group's name; the same Type change
    beside a new Name then deploys.
    Reference: https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-properties-name.html
    """
    cf = ctx.client("cloudformation")
    cb = ctx.client("codebuild")
    stack = ctx.unique_name("sim2real-xsvc-rgnamed-")
    first_name = ctx.unique_name("sim2real-xsvc-rgnamed-a-")
    second_name = ctx.unique_name("sim2real-xsvc-rgnamed-b-")

    stack_id = create_stack(ctx, cf, stack, _template(first_name, "TEST"))
    assert re.fullmatch(
        rf"arn:aws[a-z-]*:cloudformation:{re.escape(ctx.region)}:{ctx.account}"
        rf":stack/{re.escape(stack)}/[0-9a-f-]+",
        stack_id,
    ), f"CreateStack StackId {stack_id!r} is not a {stack!r} stack ARN"
    status = wait_stack(cf, stack_id)
    assert status == "CREATE_COMPLETE", (
        f"stack ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    partition = stack_id.split(":")[1]
    first_arn = f"arn:{partition}:codebuild:{ctx.region}:{ctx.account}:report-group/{first_name}"
    assert stack_outputs(cf, stack_id)["GroupArn"] == first_arn, "GetAtt Arn must name the group"
    before = _described(cb, first_arn)
    assert (before["name"], before["type"]) == (first_name, "TEST"), (
        f"the created group reads {(before['name'], before['type'])!r}"
    )

    # Break one thing: Type changes, Name stays, so the replacement would reuse a taken name.
    cf.update_stack(StackName=stack_id, TemplateBody=_template(first_name, "CODE_COVERAGE"))
    status = wait_stack(cf, stack_id)
    rows = decisive_rows(stack_events(cf, stack_id), "Group")
    assert status == "UPDATE_ROLLBACK_COMPLETE", (
        f"the same-name Type change must roll back, stack ended {status!r}: {rows!r}"
    )
    assert ("Group", "UPDATE_FAILED") in rows, f"Group never reported UPDATE_FAILED: {rows!r}"
    reasons = [
        e.get("ResourceStatusReason", "") for e in stack_events(cf, stack_id)
        if (e["LogicalResourceId"], e["ResourceStatus"]) == ("Group", "UPDATE_FAILED")
    ]
    taken = f"Report Group already exists : {first_name}"
    assert any(taken in r and "HandlerErrorCode: AlreadyExists" in r for r in reasons), (
        f"the Group UPDATE_FAILED reason must hold {taken!r} and HandlerErrorCode AlreadyExists; "
        f"reasons were {reasons!r}"
    )
    assert _physical(cf, stack_id) == first_arn, "the rolled-back stack must keep the first group"
    after = _described(cb, first_arn)
    assert (after["name"], after["type"], after["created"]) == (
        first_name, "TEST", before["created"]
    ), (
        f"the refused update must leave the group as created; it reads "
        f"{(after['name'], after['type'], after['created'])!r}"
    )
    listed = paginate(cb, "list_report_groups", "reportGroups")
    count = listed.count(first_arn)
    assert count == 1, f"ListReportGroups lists {first_arn!r} {count} times, expected once"

    # Restore: the identical Type change beside a new Name replaces the group.
    cf.update_stack(StackName=stack_id, TemplateBody=_template(second_name, "CODE_COVERAGE"))
    status = wait_stack(cf, stack_id)
    assert status == "UPDATE_COMPLETE", (
        f"Type change with a new Name ended {status!r}: "
        f"{decisive_rows(stack_events(cf, stack_id))!r}"
    )
    second_arn = f"arn:{partition}:codebuild:{ctx.region}:{ctx.account}:report-group/{second_name}"
    assert _physical(cf, stack_id) == second_arn, "the renamed group must replace the first"
    renamed = _described(cb, second_arn)
    assert (renamed["name"], renamed["type"]) == (second_name, "CODE_COVERAGE"), (
        f"the replacement reads {(renamed['name'], renamed['type'])!r}"
    )
    gone = until(lambda: cb.batch_get_report_groups(reportGroupArns=[first_arn]),
                 lambda r: r.get("reportGroups") == [])
    assert gone.get("reportGroupsNotFound") == [first_arn], (
        f"the replaced group must read as not found, got {gone!r}"
    )

    delete_stack(cf, stack_id)
    gone = until(lambda: cb.batch_get_report_groups(reportGroupArns=[second_arn]),
                 lambda r: r.get("reportGroups") == [])
    assert gone.get("reportGroupsNotFound") == [second_arn], (
        f"after the stack delete the group must read as not found, got {gone!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
