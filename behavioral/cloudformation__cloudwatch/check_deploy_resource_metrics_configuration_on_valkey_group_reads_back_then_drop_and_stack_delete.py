"""deploy-resource-metrics-configuration-on-valkey-group-reads-back-then-drop-and-stack-delete."""
from __future__ import annotations

import json
import time
from datetime import datetime

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-resource-metrics-configuration-on-valkey-group-reads-back-then-drop-and-stack-delete"
GROUP = "deploy"
SERVICES = ["cloudformation", "cloudwatch"]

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
    """CreateStack with a stack tag whose value is the run-unique ``name``; cleanup first.

    Stack tags propagate to every taggable resource. The cleanup is registered before the call, so
    a stack AWS accepted is deleted even if the call raises.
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

# A single-node Valkey group provisions and deletes in minutes, never in seconds.
_GROUP_WAIT_S = 1500.0
_FIRST_METRICS = ["valkey.command.calls", "valkey.command.duration"]
_SECOND_METRICS = ["valkey.command.calls"]


def _template(group_id, metrics):
    """A private VPC holding a one-node Valkey group; ``metrics`` None drops the configuration."""
    resources = {
        "Net": {"Type": "AWS::EC2::VPC", "Properties": {"CidrBlock": "10.83.0.0/24"}},
        "NetSubnet": {"Type": "AWS::EC2::Subnet", "Properties": {
            "VpcId": {"Ref": "Net"}, "CidrBlock": "10.83.0.0/26",
            "AvailabilityZone": {"Fn::Select": [0, {"Fn::GetAZs": ""}]},
        }},
        "CacheGuard": {"Type": "AWS::EC2::SecurityGroup", "Properties": {
            "GroupDescription": "valkey group, no ingress", "VpcId": {"Ref": "Net"},
        }},
        "CacheSubnets": {"Type": "AWS::ElastiCache::SubnetGroup", "Properties": {
            "Description": "valkey subnets", "SubnetIds": [{"Ref": "NetSubnet"}],
        }},
        "Valkey": {"Type": "AWS::ElastiCache::ReplicationGroup", "Properties": {
            "ReplicationGroupId": group_id,
            "ReplicationGroupDescription": "detailed monitoring target",
            "Engine": "valkey",
            "CacheNodeType": "cache.t4g.micro",
            "NumCacheClusters": 1,
            "AutomaticFailoverEnabled": False,
            "TransitEncryptionEnabled": True,
            "AtRestEncryptionEnabled": True,
            "CacheSubnetGroupName": {"Ref": "CacheSubnets"},
            "SecurityGroupIds": [{"Fn::GetAtt": ["CacheGuard", "GroupId"]}],
        }},
    }
    outputs = {"GroupRef": {"Value": {"Ref": "Valkey"}}}
    if metrics is not None:
        resources["Detailed"] = {
            "Type": "AWS::CloudWatch::ResourceMetricsConfiguration",
            "Properties": {
                "ResourceArn": {"Fn::Sub": "arn:${AWS::Partition}:elasticache:${AWS::Region}:"
                                           "${AWS::AccountId}:replicationgroup:${Valkey}"},
                "MetricSelections": [{"IncludeMetrics": list(metrics)}],
            },
        }
        outputs["DetailedRef"] = {"Value": {"Ref": "Detailed"}}
        outputs["DetailedCreatedAt"] = {"Value": {"Fn::GetAtt": ["Detailed", "CreatedAt"]}}
        outputs["DetailedUpdatedAt"] = {"Value": {"Fn::GetAtt": ["Detailed", "UpdatedAt"]}}
    return json.dumps({"AWSTemplateFormatVersion": "2010-09-09", "Resources": resources,
                       "Outputs": outputs})


def _read(cw, arn):
    return cw.get_resource_metrics_configuration(ResourceArn=arn)["ResourceMetricsConfiguration"]


def _expect_no_configuration(cw, arn):
    """The read of ``arn`` refuses with ResourceNotFoundException quoting that same ARN.

    The message is compared exactly with the requested ARN masked as a whole.
    """
    want = ("ResourceNotFoundException", "Resource with ARN '<arn>' not found")
    try:
        cfg = _read(cw, arn)
    except ClientError as exc:
        err = exc.response["Error"]
        text = (err.get("Message") or "").replace(arn, "<arn>")
        assert (err.get("Code"), text) == want, f"expected {want!r}, got {(err.get('Code'), text)!r}"
        return
    raise AssertionError(f"expected {want[0]} but the configuration still reads {cfg!r}")


def _shape(cfg):
    """The configuration's ARN and selected metric names, order-free."""
    return (cfg.get("ResourceArn"),
            [sorted(s.get("IncludeMetrics", [])) for s in cfg.get("MetricSelections", [])])


def _stamp(text):
    """A GetAtt timestamp as epoch seconds, whole-second precision."""
    return int(datetime.fromisoformat(text.replace("Z", "+00:00")).timestamp())


@tags("axis:happy-path", "cap:c1", "concern:deploy", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A stack's ResourceMetricsConfiguration on a Valkey group reads back through CloudWatch.

    Ref and GetAtt match the service and an update replaces the metric list in place. Dropping it
    keeps the group; deleting the stack removes both a restored configuration and the group.
    """
    cf = ctx.client("cloudformation")
    cw = ctx.client("cloudwatch")
    ec = ctx.client("elasticache")
    stack = ctx.unique_name("sim2real-xsvc-rmc-")
    group_id = ctx.unique_name("rmc-valkey-").lower()[:40]

    stack_id = create_stack(ctx, cf, stack, _template(group_id, _FIRST_METRICS))
    status = wait_stack(cf, stack_id, timeout_s=_GROUP_WAIT_S)
    assert status == "CREATE_COMPLETE", (
        f"stack ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    partition = stack_id.split(":")[1]
    arn = f"arn:{partition}:elasticache:{ctx.region}:{ctx.account}:replicationgroup:{group_id}"
    out = stack_outputs(cf, stack_id)
    assert (out["GroupRef"], out["DetailedRef"]) == (group_id, arn), (
        f"group Ref {out['GroupRef']!r}, configuration Ref {out['DetailedRef']!r}, "
        f"expected {group_id!r} and the group's ARN"
    )

    first = _read(cw, arn)
    assert _shape(first) == (arn, [sorted(_FIRST_METRICS)]), f"configuration reads {first!r}"
    created = int(first["CreatedAt"].timestamp())
    assert _stamp(out["DetailedCreatedAt"]) == created, (
        f"GetAtt CreatedAt {out['DetailedCreatedAt']!r} != service CreatedAt {first['CreatedAt']!r}"
    )

    # The update fully replaces the selection on the same configuration: CreatedAt is kept.
    cf.update_stack(StackName=stack_id, TemplateBody=_template(group_id, _SECOND_METRICS))
    status = wait_stack(cf, stack_id, timeout_s=_GROUP_WAIT_S)
    assert status == "UPDATE_COMPLETE", f"metric-list update ended {status!r}"
    second = until(lambda: _read(cw, arn), lambda c: _shape(c)[1] == [sorted(_SECOND_METRICS)])
    assert _shape(second) == (arn, [sorted(_SECOND_METRICS)]), f"after update reads {second!r}"
    assert second["CreatedAt"] == first["CreatedAt"], (
        f"CreatedAt moved from {first['CreatedAt']!r} to {second['CreatedAt']!r}: replaced"
    )
    assert second["UpdatedAt"] > first["UpdatedAt"], (
        f"UpdatedAt did not advance on update: {first['UpdatedAt']!r} then {second['UpdatedAt']!r}"
    )
    out = stack_outputs(cf, stack_id)
    assert _stamp(out["DetailedUpdatedAt"]) == int(second["UpdatedAt"].timestamp()), (
        f"GetAtt UpdatedAt {out['DetailedUpdatedAt']!r} != service {second['UpdatedAt']!r}"
    )

    # Child first: an update dropping only the configuration removes it while the group stays.
    cf.update_stack(StackName=stack_id, TemplateBody=_template(group_id, None))
    status = wait_stack(cf, stack_id, timeout_s=_GROUP_WAIT_S)
    assert status == "UPDATE_COMPLETE", f"configuration-dropping update ended {status!r}"
    assert stack_outputs(cf, stack_id) == {"GroupRef": group_id}, "group not kept by the drop"
    until_raises(lambda: _read(cw, arn))
    _expect_no_configuration(cw, arn)

    # Restore the configuration so that the stack delete itself is what has to remove it.
    cf.update_stack(StackName=stack_id, TemplateBody=_template(group_id, _FIRST_METRICS))
    status = wait_stack(cf, stack_id, timeout_s=_GROUP_WAIT_S)
    assert status == "UPDATE_COMPLETE", f"configuration-restoring update ended {status!r}"
    restored = until(lambda: _shape(_read(cw, arn)), lambda s: s[1] == [sorted(_FIRST_METRICS)])
    assert restored == (arn, [sorted(_FIRST_METRICS)]), f"restored configuration reads {restored!r}"

    delete_stack(cf, stack_id)
    until_raises(lambda: _read(cw, arn))
    _expect_no_configuration(cw, arn)
    until_raises(lambda: ec.describe_replication_groups(ReplicationGroupId=group_id))
    try:
        groups = ec.describe_replication_groups(ReplicationGroupId=group_id)["ReplicationGroups"]
    except ClientError as exc:
        err = exc.response["Error"]
        got = (err.get("Code"), (err.get("Message") or "").replace(group_id, "<group>"))
        want = ("ReplicationGroupNotFoundFault", "ReplicationGroup <group> not found.")
        assert got == want, f"group read after stack delete: expected {want!r}, got {got!r}"
    else:
        raise AssertionError(f"stack delete left the Valkey group: {len(groups)} group(s) read")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
