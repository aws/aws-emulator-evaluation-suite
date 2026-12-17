"""deploy-rulegroup-scope-change-set-requires-replacement."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-rulegroup-scope-change-set-requires-replacement"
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

_MISSING = ("WAFNonexistentItemException",
            "AWS WAF couldn’t perform the operation because your resource doesn’t exist.")


def _template(scope, description, label):
    """One unnamed rule group whose Scope and Description are the only varied properties."""
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {"Rules": {"Type": "AWS::WAFv2::RuleGroup", "Properties": {
            "Scope": scope,
            "Capacity": 20,
            "Description": description,
            "VisibilityConfig": {"SampledRequestsEnabled": False,
                                 "CloudWatchMetricsEnabled": False, "MetricName": "scopeprobe"},
            "Tags": [{"Key": "sim2real-rg", "Value": label}],
        }}},
        "Outputs": {"GroupId": {"Value": {"Fn::GetAtt": ["Rules", "Id"]}},
                    "GroupArn": {"Value": {"Fn::GetAtt": ["Rules", "Arn"]}}},
    })


def _proposed(cf, ctx, stack_id, template, label):
    """Create an UPDATE change set for ``template`` and return its ResourceChange, unexecuted."""
    name = ctx.unique_name(f"sim2real-cs-{label}-")
    cs_id = cf.create_change_set(StackName=stack_id, ChangeSetName=name,
                                 ChangeSetType="UPDATE", TemplateBody=template)["Id"]
    deadline = time.monotonic() + 120
    while True:
        cs = cf.describe_change_set(ChangeSetName=cs_id)
        if cs["Status"] in ("CREATE_COMPLETE", "FAILED"):
            break
        assert time.monotonic() < deadline, f"change set {label} still {cs['Status']!r}"
        time.sleep(2)
    assert cs["Status"] == "CREATE_COMPLETE", (
        f"change set {label} ended {cs['Status']!r}, ExecutionStatus {cs.get('ExecutionStatus')!r}"
    )
    assert cs["ExecutionStatus"] == "AVAILABLE", f"{label} ExecutionStatus {cs['ExecutionStatus']!r}"
    changes = [c["ResourceChange"] for c in cs["Changes"]]
    assert len(changes) == 1, f"change set {label} proposes {len(changes)} changes: {changes!r}"
    return changes[0]


def _summary(change):
    """The decision fields of a ResourceChange and its property-level details."""
    details = sorted(
        (d["Target"]["Attribute"], d["Target"].get("Name"), d["Target"].get("RequiresRecreation"))
        for d in change["Details"]
    )
    return (change["Action"], change["LogicalResourceId"], change["Replacement"], details)


@tags("axis:happy-path", "cap:c3", "concern:deploy", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A change set that changes a rule group's Scope proposes a replacement, Description does not.

    Scope is create-only, so its detail requires recreation Always; the rule group is untouched.
    Reference: https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-wafv2-rulegroup.html
    """
    cf = ctx.client("cloudformation")
    waf = ctx.client("wafv2")
    stack = ctx.unique_name("sim2real-cfnwaf-scope-")
    label = ctx.unique_name("scope-")

    stack_id = create_stack(ctx, cf, stack, _template("REGIONAL", "first revision", label))
    status = wait_stack(cf, stack_id)
    assert status == "CREATE_COMPLETE", (
        f"stack ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    out = stack_outputs(cf, stack_id)
    group_id = out["GroupId"]
    listed = until(lambda: [g for g in paginate_groups(waf) if g["Id"] == group_id], bool)
    assert len(listed) == 1, f"ListRuleGroups shows {len(listed)} groups with the GetAtt Id"
    group_name = listed[0]["Name"]
    assert listed[0]["ARN"] == out["GroupArn"], (
        f"ListRuleGroups ARN {listed[0]['ARN']!r} differs from GetAtt Arn {out['GroupArn']!r}"
    )

    scope_change = _proposed(cf, ctx, stack_id,
                             _template("CLOUDFRONT", "first revision", label), "scope")
    assert _summary(scope_change) == (
        "Modify", "Rules", "True", [("Properties", "Scope", "Always")]
    ), f"a Scope change proposes {_summary(scope_change)!r}"

    text_change = _proposed(cf, ctx, stack_id,
                            _template("REGIONAL", "second revision", label), "description")
    assert _summary(text_change) == (
        "Modify", "Rules", "False", [("Properties", "Description", "Never")]
    ), f"a Description change proposes {_summary(text_change)!r}"

    # Neither change set ran: the stack and the rule group are as created.
    stack_status = cf.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
    assert stack_status == "CREATE_COMPLETE", f"stack moved to {stack_status!r} without execution"
    group = waf.get_rule_group(Name=group_name, Scope="REGIONAL", Id=group_id)["RuleGroup"]
    assert (group["Description"], group["Capacity"]) == ("first revision", 20), (
        f"rule group reads Description {group['Description']!r}, Capacity {group['Capacity']!r}"
    )

    delete_stack(cf, stack_id)
    until_raises(lambda: waf.get_rule_group(Name=group_name, Scope="REGIONAL", Id=group_id))
    expect_error(lambda: waf.get_rule_group(Name=group_name, Scope="REGIONAL", Id=group_id),
                 *_MISSING)


def paginate_groups(waf):
    """Every REGIONAL rule group summary across NextMarker pages."""
    groups, kw = [], {"Scope": "REGIONAL", "Limit": 100}
    while True:
        page = waf.list_rule_groups(**kw)
        groups += page.get("RuleGroups", [])
        if not page.get("NextMarker") or not page.get("RuleGroups"):
            return groups
        kw["NextMarker"] = page["NextMarker"]


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
