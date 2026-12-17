"""deploy-resourcegroups-group-name-change-replaces-the-group."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-resourcegroups-group-name-change-replaces-the-group"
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


# ---- Check-specific: the template, then run(). ----

_GONE = ("NotFoundException", "The specified group does not exist")


def _query(tag_key):
    return json.dumps({"ResourceTypeFilters": ["AWS::AllSupported"],
                       "TagFilters": [{"Key": tag_key, "Values": ["member"]}]})


def _template(group_name, description, tag_key):
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {"Group": {"Type": "AWS::ResourceGroups::Group", "Properties": {
            "Name": group_name,
            "Description": description,
            "ResourceQuery": {"Type": "TAG_FILTERS_1_0", "Query": {
                "ResourceTypeFilters": ["AWS::AllSupported"],
                "TagFilters": [{"Key": tag_key, "Values": ["member"]}],
            }},
        }}},
        "Outputs": {
            "GroupRef": {"Value": {"Ref": "Group"}},
            "GroupArn": {"Value": {"Fn::GetAtt": ["Group", "Arn"]}},
        },
    })


def _listed(rg, name):
    """(GroupName, GroupArn) of every listed group named ``name``, across all pages."""
    return [(g["GroupName"], g["GroupArn"])
            for g in paginate(rg, "list_groups", "GroupIdentifiers")
            if g["GroupName"] == name]


def _physical_id(cf, stack_id):
    res = cf.describe_stack_resource(StackName=stack_id, LogicalResourceId="Group")
    return res["StackResourceDetail"]["PhysicalResourceId"]


@tags("axis:happy-path", "cap:c2", "concern:deploy", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Changing a stack group's Name replaces it: a new group under the new name, the old one gone.

    A Description-only update keeps the same group; Ref and GetAtt Arn follow the replacement.
    Reference: https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-resourcegroups-group.html
    """
    cf = ctx.client("cloudformation")
    rg = ctx.client("resource-groups")
    stack = ctx.unique_name("sim2real-xsvc-rgrename-")
    first = ctx.unique_name("sim2real-xsvc-rgrename-a-")
    second = ctx.unique_name("sim2real-xsvc-rgrename-b-")
    tag_key = ctx.unique_name("sim2real-rgrename-key-")

    stack_id = create_stack(ctx, cf, stack, _template(first, "first description", tag_key))
    status = wait_stack(cf, stack_id)
    assert status == "CREATE_COMPLETE", (
        f"stack ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    out = stack_outputs(cf, stack_id)
    partition = stack_id.split(":")[1]
    first_arn = f"arn:{partition}:resource-groups:{ctx.region}:{ctx.account}:group/{first}"
    assert (out["GroupRef"], out["GroupArn"]) == (first, first_arn), f"outputs {out!r}"
    listed = until(lambda: _listed(rg, first), bool)
    assert listed == [(first, first_arn)], f"ListGroups under {first!r}: {listed!r}"

    # In-place update: only the Description changes, so the group keeps its name and ARN.
    cf.update_stack(StackName=stack_id, TemplateBody=_template(first, "second description",
                                                              tag_key))
    status = wait_stack(cf, stack_id)
    assert status == "UPDATE_COMPLETE", f"description update ended {status!r}"
    assert _physical_id(cf, stack_id) == first, "a Description change replaced the group"
    kept = rg.get_group(Group=first_arn)["Group"]
    assert (kept["GroupArn"], kept.get("Description")) == (first_arn, "second description"), (
        f"after the Description update the group reads {kept!r}"
    )

    # Name is create-only: the update creates a new group and deletes the first one.
    cf.update_stack(StackName=stack_id, TemplateBody=_template(second, "second description",
                                                              tag_key))
    status = wait_stack(cf, stack_id)
    assert status == "UPDATE_COMPLETE", (
        f"rename update ended {status!r}: {decisive_rows(stack_events(cf, stack_id), 'Group')!r}"
    )
    out = stack_outputs(cf, stack_id)
    second_arn = f"arn:{partition}:resource-groups:{ctx.region}:{ctx.account}:group/{second}"
    assert (out["GroupRef"], out["GroupArn"]) == (second, second_arn), (
        f"after the rename the outputs are {out!r}"
    )
    assert _physical_id(cf, stack_id) == second, "the physical id did not move to the new name"
    listed = until(lambda: _listed(rg, second), bool)
    assert listed == [(second, second_arn)], f"ListGroups under {second!r}: {listed!r}"
    replaced = rg.get_group(Group=second)["Group"]
    assert replaced.get("Description") == "second description", f"new group {replaced!r}"
    query = rg.get_group_query(Group=second)["GroupQuery"]["ResourceQuery"]
    assert json.loads(query["Query"]) == json.loads(_query(tag_key)), f"new query {query!r}"
    until_raises(lambda: rg.get_group(Group=first_arn))
    expect_error(lambda: rg.get_group(Group=first_arn), *_GONE)
    gone = until(lambda: _listed(rg, first), lambda r: r == [])
    assert gone == [], f"the replaced group is still listed: {gone!r}"

    delete_stack(cf, stack_id)
    until_raises(lambda: rg.get_group(Group=second_arn))
    expect_error(lambda: rg.get_group(Group=second_arn), *_GONE)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
