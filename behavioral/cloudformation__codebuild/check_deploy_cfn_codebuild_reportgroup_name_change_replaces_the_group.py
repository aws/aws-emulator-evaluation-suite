"""deploy-cfn-codebuild-reportgroup-name-change-replaces-the-group."""
from __future__ import annotations

import json
import re
import time

from behavioral_harness import tags

CHECK = "deploy-cfn-codebuild-reportgroup-name-change-replaces-the-group"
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


def _template(group_name: str) -> str:
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "Group": {
                "Type": "AWS::CodeBuild::ReportGroup",
                "Properties": {
                    # Name is create-only: a different name builds a second group.
                    "Name": group_name,
                    "Type": "TEST",
                    "ExportConfig": {"ExportConfigType": "NO_EXPORT"},
                    "Tags": [{"Key": "sim2real-group", "Value": group_name}],
                },
            },
        },
        "Outputs": {
            "GroupRef": {"Value": {"Ref": "Group"}},
            "GroupArn": {"Value": {"Fn::GetAtt": ["Group", "Arn"]}},
        },
    })


def _group_arn(partition: str, ctx, name: str) -> str:
    return f"arn:{partition}:codebuild:{ctx.region}:{ctx.account}:report-group/{name}"


def _described(cb, arn: str) -> dict:
    got = cb.batch_get_report_groups(reportGroupArns=[arn])
    assert got.get("reportGroupsNotFound", []) == [] and len(got["reportGroups"]) == 1, (
        f"BatchGetReportGroups must describe exactly {arn!r}, got {got!r}"
    )
    return got["reportGroups"][0]


def _assert_group(group: dict, arn: str, name: str, stack: str) -> None:
    got = (group["arn"], group["name"], group["type"], group["exportConfig"]["exportConfigType"])
    assert got == (arn, name, "TEST", "NO_EXPORT"), (
        f"BatchGetReportGroups reads (arn, name, type, export) {got!r}, "
        f"expected {(arn, name, 'TEST', 'NO_EXPORT')!r}"
    )
    group_tags = {t["key"]: t["value"] for t in group.get("tags", [])}
    want = {"sim2real": stack, "sim2real-group": name}
    assert {k: group_tags.get(k) for k in want} == want, (
        f"report group tags {group_tags!r} lack the template and stack tags {want!r}"
    )


@tags("axis:happy-path", "cap:c3", "concern:deploy", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Changing an AWS::CodeBuild::ReportGroup's Name replaces it: a new ARN, the old group deleted.

    Ref and GetAtt Arn follow the new group, which CodeBuild lists and describes with the template.
    Reference: https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-codebuild-reportgroup.html
    """
    cf = ctx.client("cloudformation")
    cb = ctx.client("codebuild")
    stack = ctx.unique_name("sim2real-xsvc-rgname-")
    first_name = ctx.unique_name("sim2real-xsvc-rgname-a-")
    second_name = ctx.unique_name("sim2real-xsvc-rgname-b-")

    stack_id = create_stack(ctx, cf, stack, _template(first_name))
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
    first_arn = _group_arn(partition, ctx, first_name)
    out = stack_outputs(cf, stack_id)
    assert (out["GroupRef"], out["GroupArn"]) == (first_arn, first_arn), (
        f"Ref {out['GroupRef']!r} and GetAtt Arn {out['GroupArn']!r} must both be {first_arn!r}"
    )
    listed = until(lambda: paginate(cb, "list_report_groups", "reportGroups"),
                   lambda arns: first_arn in arns)
    assert listed.count(first_arn) == 1, f"ListReportGroups lists {first_arn!r} more than once"
    _assert_group(_described(cb, first_arn), first_arn, first_name, stack)

    cf.update_stack(StackName=stack_id, TemplateBody=_template(second_name))
    status = wait_stack(cf, stack_id)
    assert status == "UPDATE_COMPLETE", (
        f"Name-changing update ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    second_arn = _group_arn(partition, ctx, second_name)
    out = stack_outputs(cf, stack_id)
    assert (out["GroupRef"], out["GroupArn"]) == (second_arn, second_arn), (
        f"after the rename Ref {out['GroupRef']!r} and GetAtt Arn {out['GroupArn']!r} must both "
        f"be {second_arn!r}"
    )
    physical = cf.describe_stack_resource(StackName=stack_id, LogicalResourceId="Group")[
        "StackResourceDetail"]["PhysicalResourceId"]
    assert physical == second_arn, f"Group's physical id {physical!r}, expected {second_arn!r}"
    deleted_old = [e["ResourceStatus"] for e in stack_events(cf, stack_id)
                   if e["LogicalResourceId"] == "Group"
                   and e.get("PhysicalResourceId") == first_arn
                   and e["ResourceStatus"].startswith("DELETE_")]
    assert deleted_old[-1:] == ["DELETE_COMPLETE"], (
        f"the replaced group's delete rows were {deleted_old!r}, expected a final DELETE_COMPLETE"
    )
    _assert_group(_described(cb, second_arn), second_arn, second_name, stack)
    gone = until(lambda: cb.batch_get_report_groups(reportGroupArns=[first_arn]),
                 lambda r: r.get("reportGroups") == [])
    assert gone.get("reportGroupsNotFound") == [first_arn], (
        f"the replaced group must read as not found, got {gone!r}"
    )
    listed = until(lambda: paginate(cb, "list_report_groups", "reportGroups"),
                   lambda arns: second_arn in arns and first_arn not in arns)
    assert listed.count(second_arn) == 1, f"ListReportGroups lists {second_arn!r} more than once"

    delete_stack(cf, stack_id)
    gone = until(lambda: cb.batch_get_report_groups(reportGroupArns=[second_arn]),
                 lambda r: r.get("reportGroups") == [])
    assert gone.get("reportGroupsNotFound") == [second_arn], (
        f"after the stack delete the group must read as not found, got {gone!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
