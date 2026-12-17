"""deploy-rulegroup-name-change-replaces-rulegroup."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-rulegroup-name-change-replaces-rulegroup"
GROUP = "deploy"
SERVICES = ["cloudformation", "wafv2"]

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

_ABSENT = ("WAFNonexistentItemException",
           "AWS WAF couldn’t perform the operation because your resource doesn’t exist.")


def _metrics(name):
    return {"SampledRequestsEnabled": False, "CloudWatchMetricsEnabled": False,
            "MetricName": name}


def _block_admin_rule():
    """One byte-match rule that blocks URI paths starting with /admin."""
    return {
        "Name": "block-admin-path",
        "Priority": 0,
        "Action": {"Block": {}},
        "VisibilityConfig": _metrics("blockadminpath"),
        "Statement": {"ByteMatchStatement": {
            "SearchString": "/admin",
            "FieldToMatch": {"UriPath": {}},
            "TextTransformations": [{"Priority": 0, "Type": "LOWERCASE"}],
            "PositionalConstraint": "STARTS_WITH",
        }},
    }


def _group_template(group_name):
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {"Group": {"Type": "AWS::WAFv2::RuleGroup", "Properties": {
            "Name": group_name,
            "Scope": "REGIONAL",
            "Capacity": 20,
            "VisibilityConfig": _metrics("rulegrouprename"),
            "Rules": [_block_admin_rule()],
        }}},
        "Outputs": {
            "GroupId": {"Value": {"Fn::GetAtt": ["Group", "Id"]}},
            "GroupArn": {"Value": {"Fn::GetAtt": ["Group", "Arn"]}},
            "Namespace": {"Value": {"Fn::GetAtt": ["Group", "LabelNamespace"]}},
        },
    })


def _groups_named(wafv2, prefix):
    """ARN of every REGIONAL rule group whose name starts with ``prefix``, all pages read."""
    arns, kw = [], {"Scope": "REGIONAL", "Limit": 100}
    while True:
        page = wafv2.list_rule_groups(**kw)
        arns += [g["ARN"] for g in page.get("RuleGroups", []) if g["Name"].startswith(prefix)]
        if not page.get("NextMarker") or not page.get("RuleGroups"):
            return sorted(arns)
        kw["NextMarker"] = page["NextMarker"]


@tags("axis:happy-path", "cap:c1", "concern:deploy", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Renaming a CloudFormation RuleGroup creates a new rule group and deletes the old one.

    The new group keeps its rules, gets a fresh Id and a label namespace carrying the new name.
    Reference: https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-wafv2-rulegroup.html
    """
    cf = ctx.client("cloudformation")
    wafv2 = ctx.client("wafv2")
    family = ctx.unique_name("sim2real-xsvc-rgrename-")
    stack, old_name, new_name = f"{family}-stack", f"{family}-old", f"{family}-new"

    stack_id = create_stack(ctx, cf, stack, _group_template(old_name))
    status = wait_stack(cf, stack_id)
    assert status == "CREATE_COMPLETE", (
        f"stack ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    old = stack_outputs(cf, stack_id)
    old_physical = cf.describe_stack_resource(
        StackName=stack_id, LogicalResourceId="Group")["StackResourceDetail"]["PhysicalResourceId"]

    cf.update_stack(StackName=stack_id, TemplateBody=_group_template(new_name))
    status = wait_stack(cf, stack_id)
    assert status == "UPDATE_COMPLETE", (
        f"rename ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    new = stack_outputs(cf, stack_id)
    new_physical = cf.describe_stack_resource(
        StackName=stack_id, LogicalResourceId="Group")["StackResourceDetail"]["PhysicalResourceId"]
    assert new_physical != old_physical, f"the rename kept physical id {new_physical!r}"
    assert (new["GroupId"] != old["GroupId"], new["GroupArn"] != old["GroupArn"]) == (True, True), (
        f"Id {old['GroupId']!r} -> {new['GroupId']!r}, ARN {old['GroupArn']!r} -> {new['GroupArn']!r}"
    )

    # Independent list: only the renamed group remains among this run's groups.
    listed = until(lambda: _groups_named(wafv2, family), lambda arns: arns == [new["GroupArn"]])
    assert listed == [new["GroupArn"]], f"ListRuleGroups {listed!r}"

    group = wafv2.get_rule_group(ARN=new["GroupArn"])["RuleGroup"]
    partition = stack_id.split(":")[1]
    namespace = f"awswaf:{ctx.account}:rulegroup:{new_name}:"
    got = (group["Name"], group["Id"], group["Capacity"], group["LabelNamespace"])
    assert got == (new_name, new["GroupId"], 20, namespace), f"renamed group reads {got!r}"
    assert new["Namespace"] == namespace, f"GetAtt LabelNamespace {new['Namespace']!r}"
    assert len(group["Rules"]) == 1, f"renamed group holds {len(group['Rules'])} rules"
    rule = group["Rules"][0]
    got = (rule["Name"], rule["Action"], rule["Statement"]["ByteMatchStatement"]["SearchString"])
    assert got == ("block-admin-path", {"Block": {}}, b"/admin"), f"carried rule reads {got!r}"
    arn = f"arn:{partition}:wafv2:{ctx.region}:{ctx.account}:regional/rulegroup/{new_name}/"
    assert new["GroupArn"] == arn + new["GroupId"], f"GetAtt Arn {new['GroupArn']!r}"

    expect_error(lambda: wafv2.get_rule_group(ARN=old["GroupArn"]), *_ABSENT)

    delete_stack(cf, stack_id)
    expect_error(lambda: wafv2.get_rule_group(ARN=new["GroupArn"]), *_ABSENT)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
