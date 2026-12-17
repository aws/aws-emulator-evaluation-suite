"""deploy-firewall-rule-group-template-arn-not-applied-service-arn-stands."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-firewall-rule-group-template-arn-not-applied-service-arn-stands"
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

_TRACE_ID = re.compile(r'Trace Id: "[^"]*"')
_GROUP_ID = re.compile(r"rslvr-frg-[0-9a-f]+")
# A rule-group id of the documented shape that the service never minted.
_UNMINTED = "rslvr-frg-00000000000000b2"


def _template(group_name):
    asked_arn = {"Fn::Sub": "arn:${AWS::Partition}:route53resolver:${AWS::Region}:"
                            "${AWS::AccountId}:firewall-rule-group/" + _UNMINTED}
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {"RuleGroup": {"Type": "AWS::Route53Resolver::FirewallRuleGroup",
                                    "Properties": {
            "Name": group_name,
            "Arn": asked_arn,
            "Tags": [{"Key": "sim2real-dns-fw-group", "Value": group_name}],
        }}},
        "Outputs": {
            "RuleGroupRef": {"Value": {"Ref": "RuleGroup"}},
            "RuleGroupId": {"Value": {"Fn::GetAtt": ["RuleGroup", "Id"]}},
            "RuleGroupArn": {"Value": {"Fn::GetAtt": ["RuleGroup", "Arn"]}},
        },
    })


def _teardown(undo, *not_found):
    """A cleanup running ``undo()`` where a failed delete raises unless the code is not-found."""

    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _ids_named(r53r, name):
    rows = paginate(r53r, "list_firewall_rule_groups", "FirewallRuleGroups")
    return [(g["Id"], g["Arn"]) for g in rows if g.get("Name") == name]


def _read_error(fn):
    """The (code, message) a read raises, its trace id masked; a successful read fails."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err.get("Code"), _TRACE_ID.sub('Trace Id: "<trace>"', err.get("Message", ""))
    raise AssertionError(f"expected the read to fail, it answered {result!r}")


def _not_found(resource_id):
    return ("ResourceNotFoundException",
            f'[RSLVR-02025] Can’t find the resource with ID "{resource_id}". Trace Id: "<trace>"')


@tags("axis:happy-path", "cap:c1", "concern:deploy", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A FirewallRuleGroup's Arn is read-only: a template's Arn is not applied, the service sets it.

    GetAtt Arn equals the ARN ListFirewallRuleGroups and GetFirewallRuleGroup report for its id.
    """
    cf = ctx.client("cloudformation")
    r53r = ctx.client("route53resolver")
    group = ctx.unique_name("sim2real-xsvc-frg-arn-")

    stack_id = create_stack(ctx, cf, ctx.unique_name("sim2real-xsvc-frg-arn-stack-"),
                            _template(group))
    status = wait_stack(cf, stack_id)
    assert status == "CREATE_COMPLETE", (
        f"stack ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    out = stack_outputs(cf, stack_id)
    partition = stack_id.split(":")[1]
    prefix = f"arn:{partition}:route53resolver:{ctx.region}:{ctx.account}:firewall-rule-group/"

    listed = until(lambda: _ids_named(r53r, group), bool)
    assert len(listed) == 1, f"ListFirewallRuleGroups rows named {group!r}: {listed!r}"
    minted, listed_arn = listed[0]
    ctx.on_cleanup(_teardown(
        lambda i=minted: r53r.delete_firewall_rule_group(FirewallRuleGroupId=i),
        "ResourceNotFoundException"))
    assert _GROUP_ID.fullmatch(minted) and minted != _UNMINTED, f"listed group id {minted!r}"
    assert (out["RuleGroupRef"], out["RuleGroupId"]) == (minted, minted), (
        f"(Ref, GetAtt Id) {(out['RuleGroupRef'], out['RuleGroupId'])!r}, listed id {minted!r}"
    )
    assert (out["RuleGroupArn"], listed_arn) == (prefix + minted, prefix + minted), (
        f"(GetAtt Arn, listed Arn) {(out['RuleGroupArn'], listed_arn)!r}, "
        f"expected {prefix + minted!r}; the template asked for {prefix + _UNMINTED!r}"
    )
    got = r53r.get_firewall_rule_group(FirewallRuleGroupId=minted)["FirewallRuleGroup"]
    assert (got["Arn"], got["Name"]) == (prefix + minted, group), (
        f"GetFirewallRuleGroup (Arn, Name) {(got['Arn'], got['Name'])!r}"
    )
    err = _read_error(lambda: r53r.get_firewall_rule_group(FirewallRuleGroupId=_UNMINTED))
    assert err == _not_found(_UNMINTED), f"the template ARN's id reads {err!r}"

    delete_stack(cf, stack_id)
    gone = until(lambda: _ids_named(r53r, group), lambda rows: rows == [])
    assert gone == [], f"ListFirewallRuleGroups after the stack delete {gone!r}"
    err = _read_error(lambda: r53r.get_firewall_rule_group(FirewallRuleGroupId=minted))
    assert err == _not_found(minted), f"deleted group read {err!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
