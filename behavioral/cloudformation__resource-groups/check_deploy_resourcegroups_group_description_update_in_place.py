"""deploy-resourcegroups-group-description-update-in-place."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-resourcegroups-group-description-update-in-place"
GROUP = "deploy"
SERVICES = ["cloudformation", "resource-groups"]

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

_GROUP_ABSENT = ("NotFoundException", "The specified group does not exist")


def _template(group_name: str, description: str, tag_value: str) -> str:
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "DescribedGroup": {
                "Type": "AWS::ResourceGroups::Group",
                "Properties": {
                    "Name": group_name,
                    "Description": description,
                    "ResourceQuery": {
                        "Type": "TAG_FILTERS_1_0",
                        "Query": {
                            "ResourceTypeFilters": ["AWS::SQS::Queue"],
                            "TagFilters": [{"Key": "sim2real-member", "Values": [tag_value]}],
                        },
                    },
                },
            },
        },
        "Outputs": {
            "GroupRef": {"Value": {"Ref": "DescribedGroup"}},
            "GroupArn": {"Value": {"Fn::GetAtt": ["DescribedGroup", "Arn"]}},
        },
    })


def _listed_arns(rg, name):
    return [g["GroupArn"] for g in paginate(rg, "list_groups", "GroupIdentifiers")
            if g["GroupName"] == name]


@tags("axis:happy-path", "cap:c2", "concern:deploy", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A stack update that changes only an AWS::ResourceGroups::Group Description updates the same
    group in place: GetGroup shows the new description, the ARN and query stay as they were.

    Reference: https://docs.aws.amazon.com/ARG/latest/userguide/updating-resource-groups.html
    Reference: https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-resourcegroups-group.html
    """
    cf = ctx.client("cloudformation")
    rg = ctx.client("resource-groups")
    group_name = ctx.unique_name("sim2real-xsvc-rgdesc-")
    tag_value = ctx.unique_name("sim2real-xsvc-rgdesc-tag-")
    first = f"initial description {ctx.unique_name('run-')}"
    second = f"revised description {ctx.unique_name('run-')}"
    stack = ctx.unique_name("sim2real-xsvc-rgdesc-stack-")

    stack_id = create_stack(ctx, cf, stack, _template(group_name, first, tag_value))
    status = wait_stack(cf, stack_id)
    assert status == "CREATE_COMPLETE", (
        f"stack ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    before = stack_outputs(cf, stack_id)
    assert before["GroupRef"] == group_name, f"Ref {before['GroupRef']!r} != {group_name!r}"
    arn_shape = (rf"arn:aws[a-z-]*:resource-groups:{re.escape(ctx.region)}:"
                 rf"{re.escape(ctx.account)}:group/{re.escape(group_name)}")
    assert re.fullmatch(arn_shape, before["GroupArn"]), (
        f"GetAtt Arn is not a group ARN: {before['GroupArn']!r}"
    )
    assert _listed_arns(rg, group_name) == [before["GroupArn"]], "ListGroups disagrees with GetAtt"
    group = rg.get_group(Group=group_name)["Group"]
    assert (group["GroupArn"], group["Description"]) == (before["GroupArn"], first), (
        f"GetGroup before the update reads {group!r}"
    )
    query_before = rg.get_group_query(Group=group_name)["GroupQuery"]["ResourceQuery"]

    cf.update_stack(StackName=stack_id, TemplateBody=_template(group_name, second, tag_value))
    status = wait_stack(cf, stack_id)
    assert status == "UPDATE_COMPLETE", (
        f"description update ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    # In place: the group resource never re-entered CREATE during the update.
    rows = decisive_rows(stack_events(cf, stack_id), "DescribedGroup")
    assert rows == [("DescribedGroup", "CREATE_COMPLETE"), ("DescribedGroup", "UPDATE_COMPLETE")], (
        f"group resource rows {rows!r}"
    )
    after = stack_outputs(cf, stack_id)
    assert after == before, f"outputs changed across a description update: {before!r} -> {after!r}"

    group = until(lambda: rg.get_group(Group=group_name)["Group"],
                  lambda g: g.get("Description") == second)
    assert (group["Name"], group["GroupArn"]) == (group_name, before["GroupArn"]), (
        f"GetGroup after the update reads {group!r}"
    )
    query_after = rg.get_group_query(Group=group_name)["GroupQuery"]["ResourceQuery"]
    assert query_after == query_before, f"query changed: {query_before!r} -> {query_after!r}"
    assert json.loads(query_after["Query"]) == {
        "ResourceTypeFilters": ["AWS::SQS::Queue"],
        "TagFilters": [{"Key": "sim2real-member", "Values": [tag_value]}],
    }, f"query reads {query_after!r}"

    delete_stack(cf, stack_id)
    until_raises(lambda: rg.get_group(Group=group_name))
    expect_error(lambda: rg.get_group(Group=group_name), *_GROUP_ABSENT)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
