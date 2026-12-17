"""deploy-firewall-rule-group-name-change-replaces-group."""

from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-firewall-rule-group-name-change-replaces-group"
GROUP = "deploy"
SERVICES = ["cloudformation", "route53resolver"]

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


def is_subsequence(want, rows):
    """True when ``want`` occurs in ``rows`` in order (gaps allowed)."""
    it = iter(rows)
    return all(w in it for w in want)


# ---- Check-specific: the template, then run(). ----

_TRACE = re.compile(r'Trace Id: "[^"]*"')


def _not_found(group_id):
    return ("ResourceNotFoundException",
            f'[RSLVR-02025] Can’t find the resource with ID "{group_id}". Trace Id: "<trace>"')


def _template(group_name):
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {"Group": {"Type": "AWS::Route53Resolver::FirewallRuleGroup", "Properties": {
            "Name": group_name,
            "Tags": [{"Key": "sim2real-rule-group", "Value": group_name}],
        }}},
        "Outputs": {
            "GroupRef": {"Value": {"Ref": "Group"}},
            "GroupArn": {"Value": {"Fn::GetAtt": ["Group", "Arn"]}},
        },
    })


def _read_error(fn):
    """(code, message with the trace id masked) of the ClientError ``fn()`` raises."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err.get("Code"), _TRACE.sub('Trace Id: "<trace>"', err.get("Message", ""))
    raise AssertionError(f"expected a refusal but the call succeeded: {result!r}")


def _own_groups(r53r, *names):
    rows = paginate(r53r, "list_firewall_rule_groups", "FirewallRuleGroups")
    return sorted((g["Name"], g["Id"]) for g in rows if g.get("Name") in names)


@tags("axis:happy-path", "cap:c4", "concern:deploy", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Changing a stack FirewallRuleGroup's Name replaces it: a new group id, the old one gone.

    The new group carries the new name and tags, the old id answers ResourceNotFoundException.
    """
    cf = ctx.client("cloudformation")
    r53r = ctx.client("route53resolver")
    stack = ctx.unique_name("sim2real-xsvc-frg-rename-")
    first = ctx.unique_name("sim2real-xsvc-frg-a-")
    second = ctx.unique_name("sim2real-xsvc-frg-b-")

    stack_id = create_stack(ctx, cf, stack, _template(first))
    status = wait_stack(cf, stack_id)
    assert status == "CREATE_COMPLETE", (
        f"stack ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    partition = stack_id.split(":")[1]
    before = stack_outputs(cf, stack_id)
    old_id = before["GroupRef"]
    assert re.fullmatch(r"rslvr-frg-[0-9a-f]+", old_id), f"Ref {old_id!r} is not a rule group id"
    listed = until(lambda: _own_groups(r53r, first, second), bool)
    assert listed == [(first, old_id)], f"ListFirewallRuleGroups shows {listed!r}, Ref {old_id!r}"
    old_arn = f"arn:{partition}:route53resolver:{ctx.region}:{ctx.account}:firewall-rule-group/{old_id}"
    got = r53r.get_firewall_rule_group(FirewallRuleGroupId=old_id)["FirewallRuleGroup"]
    assert (got["Name"], got["Arn"], before["GroupArn"]) == (first, old_arn, old_arn), (
        f"group (Name, Arn, GetAtt Arn) {(got['Name'], got['Arn'], before['GroupArn'])!r}"
    )

    cf.update_stack(StackName=stack_id, TemplateBody=_template(second))
    status = wait_stack(cf, stack_id)
    assert status == "UPDATE_COMPLETE", (
        f"rename update ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    after = stack_outputs(cf, stack_id)
    new_id = after["GroupRef"]
    assert re.fullmatch(r"rslvr-frg-[0-9a-f]+", new_id), f"Ref {new_id!r} is not a rule group id"
    assert new_id != old_id, f"the rename kept group id {old_id!r}: no replacement happened"
    physical = cf.describe_stack_resource(
        StackName=stack_id, LogicalResourceId="Group"
    )["StackResourceDetail"]["PhysicalResourceId"]
    assert physical == new_id, f"stack resource id {physical!r}, Ref {new_id!r}"
    # Replacement creates the new group, then deletes the old one in the cleanup phase.
    rows = decisive_rows(stack_events(cf, stack_id), "Group")
    want = [("Group", "UPDATE_COMPLETE"), ("Group", "DELETE_COMPLETE")]
    assert is_subsequence(want, rows), f"Group events {rows!r} lack {want!r}"

    new_arn = f"arn:{partition}:route53resolver:{ctx.region}:{ctx.account}:firewall-rule-group/{new_id}"
    got = r53r.get_firewall_rule_group(FirewallRuleGroupId=new_id)["FirewallRuleGroup"]
    assert (got["Name"], got["Arn"], after["GroupArn"]) == (second, new_arn, new_arn), (
        f"replacement (Name, Arn, GetAtt Arn) {(got['Name'], got['Arn'], after['GroupArn'])!r}"
    )
    group_tags = paginate(r53r, "list_tags_for_resource", "Tags", ResourceArn=new_arn)
    tag_map = {t["Key"]: t["Value"] for t in group_tags}
    assert tag_map.get("sim2real-rule-group") == second, f"replacement tags {tag_map!r}"

    until_raises(lambda: r53r.get_firewall_rule_group(FirewallRuleGroupId=old_id))
    err = _read_error(lambda: r53r.get_firewall_rule_group(FirewallRuleGroupId=old_id))
    assert err == _not_found(old_id), f"old group read {err!r}, expected {_not_found(old_id)!r}"
    listed = until(lambda: _own_groups(r53r, first, second), lambda r: r == [(second, new_id)])
    assert listed == [(second, new_id)], f"after the rename the listing shows {listed!r}"

    delete_stack(cf, stack_id)
    until_raises(lambda: r53r.get_firewall_rule_group(FirewallRuleGroupId=new_id))
    err = _read_error(lambda: r53r.get_firewall_rule_group(FirewallRuleGroupId=new_id))
    assert err == _not_found(new_id), f"deleted group read {err!r}, expected {_not_found(new_id)!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
