"""deploy-xray-group-get-att-group-arn-is-the-minted-arn-through-update-and-delete."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-xray-group-get-att-group-arn-is-the-minted-arn-through-update-and-delete"
GROUP = "deploy"
SERVICES = ["cloudformation", "xray"]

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

_FILTER = "responsetime > 3"
_INSIGHTS = {"InsightsEnabled": False, "NotificationsEnabled": False}


def _template(group, filter_expression):
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {"Traces": {"Type": "AWS::XRay::Group", "Properties": {
            "GroupName": group,
            "FilterExpression": filter_expression,
            "InsightsConfiguration": _INSIGHTS,
            "Tags": [{"Key": "sim2real-group", "Value": group}],
        }}},
        "Outputs": {
            "GroupRef": {"Value": {"Ref": "Traces"}},
            "GroupArnAtt": {"Value": {"Fn::GetAtt": ["Traces", "GroupARN"]}},
        },
    })


def _listed(xray, group):
    """Every GetGroups entry, across all pages, named ``group``."""
    return [g for g in paginate(xray, "get_groups", "Groups") if g["GroupName"] == group]


@tags("axis:happy-path", "cap:c3", "concern:deploy", "concern:representation", "plane:control")
def run(ctx) -> None:
    """X-Ray mints an AWS::XRay::Group's GroupARN: Ref and GetAtt GroupARN equal the ARN GetGroups
    lists for the name, that ARN reads the group back, and it survives an in-place filter update.

    Reference: https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-xray-group.html
    """
    cf = ctx.client("cloudformation")
    xray = ctx.client("xray")
    stack = ctx.unique_name("sim2real-xsvc-gstack-")
    group = ctx.unique_name("sim2real-xsvc-g-")

    stack_id = create_stack(ctx, cf, stack, _template(group, _FILTER))
    status = wait_stack(cf, stack_id)
    assert status == "CREATE_COMPLETE", (
        f"stack ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    partition = stack_id.split(":")[1]
    out = stack_outputs(cf, stack_id)
    assert out["GroupRef"] == out["GroupArnAtt"], "Ref and GetAtt GroupARN name different ARNs"
    minted = out["GroupArnAtt"]
    prefix = f"arn:{partition}:xray:{ctx.region}:{ctx.account}:group/{group}/"
    suffix = minted[len(prefix):] if minted.startswith(prefix) else ""
    assert suffix and "/" not in suffix, (
        f"GetAtt GroupARN is not <group prefix>/<id>: {len(minted)} chars, "
        f"prefix match {minted.startswith(prefix)}"
    )

    # The independent, paginated listing reports the same ARN and every templated property.
    listed = until(lambda: _listed(xray, group), bool)
    assert len(listed) == 1, f"{len(listed)} groups listed under the declared name"
    assert listed[0]["GroupARN"] == minted, "GetGroups reports another ARN than GetAtt GroupARN"
    got = {k: listed[0].get(k) for k in ("FilterExpression", "InsightsConfiguration")}
    want = {"FilterExpression": _FILTER, "InsightsConfiguration": _INSIGHTS}
    assert got == want, f"listed group properties {got!r}, expected {want!r}"
    group_tags = {t["Key"]: t["Value"] for t in paginate(
        xray, "list_tags_for_resource", "Tags", ResourceARN=minted)
        if not t["Key"].startswith("aws:")}
    assert group_tags == {"sim2real": stack, "sim2real-group": group}, (
        f"group tags {sorted(group_tags)!r}, expected the stack tag and the template tag"
    )

    # FilterExpression updates without interruption: the same ARN now reads the new filter.
    cf.update_stack(StackName=stack_id, TemplateBody=_template(group, "responsetime > 7"))
    status = wait_stack(cf, stack_id)
    assert status == "UPDATE_COMPLETE", (
        f"filter update ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    assert stack_outputs(cf, stack_id)["GroupArnAtt"] == minted, "the update minted a new ARN"
    by_arn = until(lambda: xray.get_group(GroupARN=minted)["Group"],
                   lambda g: g.get("FilterExpression") == "responsetime > 7")
    assert (by_arn["GroupName"], by_arn["GroupARN"]) == (group, minted), (
        "GetGroup by the GetAtt ARN read another group"
    )

    delete_stack(cf, stack_id)
    until(lambda: _listed(xray, group), lambda rows: rows == [])
    try:
        xray.get_group(GroupName=group)
    except ClientError as exc:
        got = (exc.response["Error"]["Code"], exc.response["Error"]["Message"])
    else:
        raise AssertionError("GetGroup still reads the group after the stack delete")
    assert got == ("InvalidRequestException", "Group not found"), f"GetGroup refused with {got!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
