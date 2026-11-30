"""deploy-route53-alias-recordset-without-evaluate-target-health."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags


CHECK = "deploy-route53-alias-recordset-without-evaluate-target-health"
GROUP = 'deploy'
SERVICES = ['cloudformation', 'route53']


def _list_all(r53, zone_id, **extra):
    out = []
    kwargs = {"HostedZoneId": zone_id}
    kwargs.update(extra)
    while True:
        resp = r53.list_resource_record_sets(**kwargs)
        out.extend(resp["ResourceRecordSets"])
        if not resp.get("IsTruncated"):
            return out
        kwargs["StartRecordName"] = resp["NextRecordName"]
        kwargs["StartRecordType"] = resp["NextRecordType"]
        if resp.get("NextRecordIdentifier"):
            kwargs["StartRecordIdentifier"] = resp["NextRecordIdentifier"]


def _at(rrsets, name, rtype):
    return [r for r in rrsets if r["Name"] == name and r["Type"] == rtype]


# ---- helpers shared by every CloudFormation-driven check in this suite ----

_TERMINAL = frozenset({
    "CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED",
    "DELETE_COMPLETE", "DELETE_FAILED", "UPDATE_COMPLETE", "UPDATE_ROLLBACK_COMPLETE",
    "UPDATE_FAILED", "UPDATE_ROLLBACK_FAILED", "IMPORT_COMPLETE", "IMPORT_ROLLBACK_COMPLETE",
    "IMPORT_ROLLBACK_FAILED",
})
_DELETE_BUDGET_S = 600.0  # per stack; at most two stacks fit the suites' 1800 s cleanup budget


def paginate(client, op, key, **kw):
    """Collect every item under ``key`` from every page ``op`` returns, so absence is observed
    rather than assumed from a single page.

    A ``key`` the operation's output model omits fails loudly rather than quietly reading as [].
    """
    model = client.meta.service_model.operation_model(client.meta.method_to_api_mapping[op])
    assert key in model.output_shape.members, f"{op} output has no member {key!r}"
    return [x for page in client.get_paginator(op).paginate(**kw) for x in page.get(key, [])]


def wait_stack(cf, stack_id, terminal=_TERMINAL, timeout_s=300.0):
    """Poll DescribeStacks by StackId every 2 seconds and return the first status seen in
    ``terminal``.

    A raised ClientError is never read as a stand-in for completion or deletion; it propagates.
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
    """Delete the stack by its id within one overall deadline; raise unless it lands on
    DELETE_COMPLETE. Calling this a second time on an already-deleted stack is harmless.

    A stack still mid create or update is waited out first; a failed delete reports each
    resource's own reason.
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
    """Resolve ``stack_id`` from ``name`` via DescribeStacks when it is not already known, then
    delete_stack it.

    A ``name`` CloudFormation reports as never having existed has nothing left to remove; the
    lookup catches the client's own exception type, so this helper needs no extra import.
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
    """Create the stack tagged sim2real=<name>, a tag CloudFormation copies onto every taggable
    resource it provisions, registering the teardown before CreateStack is called.

    ``name`` is drawn from ctx.unique_name("sim2real-..."), so the tag is unique to this run, and
    the teardown still runs if CreateStack raises after AWS has already accepted the stack.
    """
    created = {}
    ctx.on_cleanup(lambda: delete_stack_named(cf, name, created.get("StackId")))
    created["StackId"] = cf.create_stack(
        StackName=name, TemplateBody=template, Tags=[{"Key": "sim2real", "Value": name}], **kw
    )["StackId"]
    return created["StackId"]


def stack_outputs(cf, stack_id):
    """Map the stack's current Outputs to {OutputKey: OutputValue}."""
    stack = cf.describe_stacks(StackName=stack_id)["Stacks"][0]
    return {o["OutputKey"]: o["OutputValue"] for o in stack.get("Outputs", [])}


def stack_events(cf, stack_id):
    """Every row DescribeStackEvents reports for the stack, ordered oldest first."""
    return paginate(cf, "describe_stack_events", "StackEvents", StackName=stack_id)[::-1]


def _template(zone_name):
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "Zone": {"Type": "AWS::Route53::HostedZone", "Properties": {"Name": zone_name}},
            "Target": {"Type": "AWS::Route53::RecordSet", "Properties": {
                "HostedZoneId": {"Ref": "Zone"}, "Name": f"www.{zone_name}", "Type": "A",
                "TTL": "60", "ResourceRecords": ["203.0.113.5"]}},
            "Alias": {"Type": "AWS::Route53::RecordSet", "DependsOn": "Target", "Properties": {
                "HostedZoneId": {"Ref": "Zone"}, "Name": f"alias.{zone_name}", "Type": "A",
                "AliasTarget": {"HostedZoneId": {"Fn::GetAtt": ["Zone", "Id"]},
                                "DNSName": f"www.{zone_name}"}}},
        },
        "Outputs": {"ZoneId": {"Value": {"Ref": "Zone"}}},
    })


@tags("axis:happy-path", "cap:c3", "concern:deploy", "concern:representation", "plane:control")
def run(ctx) -> None:
    """An AWS::Route53::RecordSet alias that omits the optional AliasTarget.EvaluateTargetHealth
    deploys, and the alias reads back with EvaluateTargetHealth false and answers the target's value.
    """
    route53 = ctx.client("route53")
    cfn = ctx.client("cloudformation")
    base = ctx.unique_name("sim2real-r53al-")
    zone_name = f"{base}.test."
    stack_id = create_stack(ctx, cfn, ctx.unique_name("sim2real-r53al-"), _template(zone_name))
    status = wait_stack(cfn, stack_id)
    assert status == "CREATE_COMPLETE", (
        f"stack ended {status!r}: "
        f"{[(e['LogicalResourceId'], e.get('ResourceStatusReason')) for e in stack_events(cfn, stack_id) if e['ResourceStatus'] == 'CREATE_FAILED']!r}"
    )
    zone_id = stack_outputs(cfn, stack_id)["ZoneId"]
    alias = _at(_list_all(route53, zone_id), f"alias.{zone_name}", "A")
    assert len(alias) == 1, alias
    assert alias[0]["AliasTarget"]["DNSName"] == f"www.{zone_name}", alias
    assert alias[0]["AliasTarget"]["EvaluateTargetHealth"] is False, alias
    answer = route53.test_dns_answer(HostedZoneId=zone_id, RecordName=f"alias.{zone_name}",
                                     RecordType="A")
    assert answer["RecordData"] == ["203.0.113.5"], answer


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
