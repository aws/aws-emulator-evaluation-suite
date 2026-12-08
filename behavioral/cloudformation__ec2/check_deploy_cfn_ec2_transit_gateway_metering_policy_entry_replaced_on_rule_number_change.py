"""deploy-cfn-ec2-transit-gateway-metering-policy-entry-replaced-on-rule-number-change."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-cfn-ec2-transit-gateway-metering-policy-entry-replaced-on-rule-number-change"
GROUP = "deploy"
SERVICES = ["cloudformation", "ec2"]

# ---- CloudFormation helpers ----

_TERMINAL = frozenset({
    "CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED",
    "DELETE_COMPLETE", "DELETE_FAILED", "UPDATE_COMPLETE", "UPDATE_ROLLBACK_COMPLETE",
    "UPDATE_FAILED", "UPDATE_ROLLBACK_FAILED", "IMPORT_COMPLETE", "IMPORT_ROLLBACK_COMPLETE",
    "IMPORT_ROLLBACK_FAILED",
})
_DELETE_BUDGET_S = 600.0  # per stack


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

_FIRST_RULE = 140
_SECOND_RULE = 155
# Each metering policy is born with a catch-all entry on the top rule number.
_CATCH_ALL = "32767"
_MATCH = {
    "SourceTransitGatewayAttachmentType": "vpc",
    "SourceCidrBlock": "10.84.0.0/16",
    "SourcePortRange": "1024-2048",
    "DestinationCidrBlock": "10.85.0.0/20",
    "DestinationPortRange": "8080-8090",
    "Protocol": "17",
}


def _template(label, rule_number):
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "Tgw": {"Type": "AWS::EC2::TransitGateway", "Properties": {
                "Description": f"{label} replacement probe",
                "DefaultRouteTableAssociation": "disable",
                "DefaultRouteTablePropagation": "disable",
                "Tags": [{"Key": "Name", "Value": label}],
            }},
            "Policy": {"Type": "AWS::EC2::TransitGatewayMeteringPolicy", "Properties": {
                "TransitGatewayId": {"Ref": "Tgw"},
            }},
            "Rule": {"Type": "AWS::EC2::TransitGatewayMeteringPolicyEntry", "Properties": {
                "TransitGatewayMeteringPolicyId": {"Ref": "Policy"},
                "PolicyRuleNumber": rule_number,
                "MeteredAccount": "transit-gateway-owner",
                **_MATCH,
            }},
        },
        "Outputs": {
            "TgwId": {"Value": {"Ref": "Tgw"}},
            "PolicyId": {"Value": {"Ref": "Policy"}},
            "RuleRef": {"Value": {"Ref": "Rule"}},
            "RuleState": {"Value": {"Fn::GetAtt": ["Rule", "State"]}},
        },
    })


def _entries_by_rule(ec2, policy_id):
    """Entries of the policy that EC2 does not report as deleted, keyed by rule number."""
    rows, token = [], None
    while True:
        kw = {"NextToken": token} if token else {}
        page = ec2.get_transit_gateway_metering_policy_entries(
            TransitGatewayMeteringPolicyId=policy_id, MaxResults=100, **kw)
        rows.extend(page["TransitGatewayMeteringPolicyEntries"])
        token = page.get("NextToken")
        if not token:
            break
    return {str(r["PolicyRuleNumber"]): r for r in rows if r.get("State") != "deleted"}


def _gateway_policy_ids(ec2, tgw_id):
    ids, token = [], None
    while True:
        kw = {"NextToken": token} if token else {}
        page = ec2.describe_transit_gateway_metering_policies(MaxResults=100, **kw)
        ids.extend(p["TransitGatewayMeteringPolicyId"]
                   for p in page["TransitGatewayMeteringPolicies"]
                   if p.get("TransitGatewayId") == tgw_id)
        token = page.get("NextToken")
        if not token:
            return ids


def _available(entries, rule):
    """True once ``rule`` is listed and has reached its terminal State, available."""
    return entries.get(str(rule), {}).get("State") == "available"


def _update_rows(events, stack_id, logical_id):
    """``(physical id, status, reason)`` of ``logical_id``'s rows since the stack's last update."""
    starts = [i for i, e in enumerate(events) if e.get("PhysicalResourceId") == stack_id
              and e["ResourceStatus"] == "UPDATE_IN_PROGRESS"]
    assert starts, f"no stack UPDATE_IN_PROGRESS row among {len(events)} events"
    return [(e.get("PhysicalResourceId"), e["ResourceStatus"], e.get("ResourceStatusReason"))
            for e in events[starts[-1]:] if e["LogicalResourceId"] == logical_id]


def _summary(entry):
    return {"MeteredAccount": entry.get("MeteredAccount"), "State": entry.get("State"),
            "Rule": entry.get("MeteringPolicyRule")}


@tags("axis:happy-path", "cap:c1", "concern:deploy", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Changing a stacked metering entry's rule number replaces it inside the same EC2 policy.

    EC2 then holds the full match rule under the new number only, and the stack's delete removes
    the policy.
    """
    cf = ctx.client("cloudformation")
    ec2 = ctx.client("ec2")
    stack = ctx.unique_name("sim2real-cfntgwmx-")

    stack_id = create_stack(ctx, cf, stack, _template(stack, _FIRST_RULE))
    status = wait_stack(cf, stack_id, timeout_s=900.0)
    assert status == "CREATE_COMPLETE", (
        f"stack ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    out = stack_outputs(cf, stack_id)
    tgw_id, policy_id = out["TgwId"], out["PolicyId"]

    listed = until(lambda: _gateway_policy_ids(ec2, tgw_id), bool)
    assert listed == [policy_id], f"policies of the gateway {listed!r}, Ref {policy_id!r}"

    want = {"MeteredAccount": "transit-gateway-owner", "State": "available", "Rule": _MATCH}
    first = until(lambda: _entries_by_rule(ec2, policy_id),
                  lambda e: _available(e, _FIRST_RULE) and _available(e, _CATCH_ALL))
    assert sorted(first) == [str(_FIRST_RULE), _CATCH_ALL], f"entries {sorted(first)!r}"
    assert _summary(first[str(_FIRST_RULE)]) == want, (
        f"entry {_FIRST_RULE} reads {_summary(first[str(_FIRST_RULE)])!r}, expected {want!r}"
    )
    assert out["RuleRef"] == f"{policy_id}|{_FIRST_RULE}", f"entry Ref {out['RuleRef']!r}"
    assert out["RuleState"] == first[str(_FIRST_RULE)]["State"], (
        f"GetAtt State {out['RuleState']!r} vs EC2 {first[str(_FIRST_RULE)]['State']!r}"
    )

    old_physical = cf.describe_stack_resource(StackName=stack_id, LogicalResourceId="Rule")[
        "StackResourceDetail"]["PhysicalResourceId"]
    assert old_physical == out["RuleRef"], "Rule physical id differs from its Ref before update"

    # PolicyRuleNumber is create-only: the update must replace the entry, not edit it in place.
    cf.update_stack(StackName=stack_id, TemplateBody=_template(stack, _SECOND_RULE))
    status = wait_stack(cf, stack_id, timeout_s=600.0)
    assert status == "UPDATE_COMPLETE", (
        f"rule-number update ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    second = until(lambda: _entries_by_rule(ec2, policy_id),
                   lambda e: str(_FIRST_RULE) not in e and _available(e, _SECOND_RULE)
                   and _available(e, _CATCH_ALL))
    assert sorted(second) == [str(_SECOND_RULE), _CATCH_ALL], f"entries {sorted(second)!r}"
    assert _summary(second[str(_SECOND_RULE)]) == want, (
        f"entry {_SECOND_RULE} reads {_summary(second[str(_SECOND_RULE)])!r}, expected {want!r}"
    )
    # Timestamps move with any policy edit; only the catch-all's meaning must hold still.
    kept, was = _summary(second[_CATCH_ALL]), _summary(first[_CATCH_ALL])
    assert was["State"] == kept["State"] == "available", (
        f"catch-all State before {was['State']!r}, after {kept['State']!r}"
    )
    assert kept == was, f"the catch-all entry changed: {kept!r} vs {was!r}"
    after = stack_outputs(cf, stack_id)
    assert (after["PolicyId"], after["RuleRef"]) == (policy_id, f"{policy_id}|{_SECOND_RULE}"), (
        f"after replacement the outputs are {after!r}"
    )
    physical = cf.describe_stack_resource(StackName=stack_id, LogicalResourceId="Rule")[
        "StackResourceDetail"]["PhysicalResourceId"]
    assert physical == after["RuleRef"], f"Rule physical id {physical!r} vs Ref {after['RuleRef']!r}"

    # The update's own events: a new entry is made under the new number, then the old one deleted.
    events = stack_events(cf, stack_id)
    rule_rows = _update_rows(events, stack_id, "Rule")
    decisive = [(pid, st) for pid, st, _ in rule_rows if not st.endswith("_IN_PROGRESS")]
    assert decisive == [(physical, "UPDATE_COMPLETE"), (old_physical, "DELETE_COMPLETE")], (
        f"Rule's decisive update rows {decisive!r}; expected the new entry's UPDATE_COMPLETE "
        f"then the old entry's DELETE_COMPLETE"
    )
    replacing = ("Requested update requires the creation of a new physical resource; "
                 "hence creating one.")
    assert any(st == "UPDATE_IN_PROGRESS" and why == replacing for _, st, why in rule_rows), (
        f"no Rule row announces a replacement: {[(st, why) for _, st, why in rule_rows]!r}"
    )
    assert _update_rows(events, stack_id, "Policy") == [], "the update touched the Policy resource"

    delete_stack(cf, stack_id)
    until_raises(lambda: _entries_by_rule(ec2, policy_id), timeout_s=300.0)
    absent = ("InvalidTransitGatewayMeteringPolicyId.NotFound",
              f"Transit Gateway Metering Policy Id {policy_id} was deleted or does not exist.")
    expect_error(lambda: _entries_by_rule(ec2, policy_id), *absent)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
