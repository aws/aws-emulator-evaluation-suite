"""resource-metrics-second-create-on-a-configured-group-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "resource-metrics-second-create-on-a-configured-group-rejected"
GROUP = "state"
SERVICES = ["cloudwatch"]

_FIRST = ["valkey.memory.used", "valkey.commands.processed"]
_SECOND = ["valkey.keyspace.hits"]
_CREATE_WAIT_S = 1500
_DELETE_WAIT_S = 840
_TAGS = [{"Key": "sim2real", "Value": CHECK}]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple:
    """``(code, message)`` of the error ``fn`` raises; an unexpected success raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message") or ""
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _group(ec, group_id: str) -> dict | None:
    try:
        return ec.describe_replication_groups(ReplicationGroupId=group_id)["ReplicationGroups"][0]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ReplicationGroupNotFoundFault":
            return None
        raise


def _poll(ctx, read, done, what: str, budget_s: float):
    """Read until ``done(value)``, backing off from 2 s to 30 s, within the check's time left."""
    left = ctx.time_left()
    deadline = time.monotonic() + (budget_s if left is None else min(budget_s, max(5.0, left - 20)))
    pause = 2.0
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} did not happen in time; last read {value!r}")
        time.sleep(pause)
        pause = min(pause * 2, 30.0)


def _delete_group(ctx, ec, group_id: str) -> None:
    """Delete the replication group once it can be deleted, then wait until it is gone."""
    current = _poll(
        ctx, lambda: _group(ec, group_id),
        lambda g: g is None or g["Status"] not in ("creating", "modifying", "snapshotting"),
        f"replication group {group_id} settling before its delete", _DELETE_WAIT_S,
    )
    if current is None:
        return
    if current["Status"] != "deleting":
        try:
            ec.delete_replication_group(ReplicationGroupId=group_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ReplicationGroupNotFoundFault":
                raise
    _poll(ctx, lambda: _group(ec, group_id), lambda g: g is None,
          f"replication group {group_id} deletion", _DELETE_WAIT_S)


def _delete_security_group(ctx, ec2, group: str) -> None:
    """Delete the group once the deleted cache node's network interfaces have let go of it."""
    _poll(
        ctx,
        lambda: ec2.describe_network_interfaces(
            Filters=[{"Name": "group-id", "Values": [group]}]
        )["NetworkInterfaces"],
        lambda enis: not enis,
        f"network interfaces releasing security group {group}", _DELETE_WAIT_S,
    )
    try:
        ec2.delete_security_group(GroupId=group)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "InvalidGroup.NotFound":
            raise


def _selections(cfg: dict) -> list:
    return [sorted(s["IncludeMetrics"]) for s in cfg.get("MetricSelections", [])]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """A Valkey replication group holds one metrics configuration: Get returns what the create set,
    a second create is refused with ConflictException and changes nothing, and after a delete the
    identical second create succeeds.
    """
    cw = ctx.client("cloudwatch")
    ec = ctx.client("elasticache")
    ec2 = ctx.client("ec2")
    net = ctx.network()
    group_id = ctx.unique_name("sim2real-rmc-").lower()[:40]

    sg = ec2.create_security_group(
        GroupName=group_id, Description="sim2real cache group with no inbound rule",
        VpcId=net.vpc_id,
        TagSpecifications=[{"ResourceType": "security-group", "Tags": _TAGS}],
    )["GroupId"]
    ctx.on_cleanup(lambda: _delete_security_group(ctx, ec2, sg))

    ec.create_cache_subnet_group(
        CacheSubnetGroupName=group_id, CacheSubnetGroupDescription="sim2real cache subnets",
        SubnetIds=net.subnet_ids, Tags=_TAGS,
    )
    ctx.on_cleanup(_teardown(
        lambda: ec.delete_cache_subnet_group(CacheSubnetGroupName=group_id),
        "CacheSubnetGroupNotFoundFault",
    ))

    ec.create_replication_group(
        ReplicationGroupId=group_id, ReplicationGroupDescription="sim2real metrics configuration",
        Engine="valkey", CacheNodeType="cache.t4g.micro", NumCacheClusters=1,
        AutomaticFailoverEnabled=False, SnapshotRetentionLimit=0, TransitEncryptionEnabled=True,
        CacheSubnetGroupName=group_id, SecurityGroupIds=[sg], Tags=_TAGS,
    )
    ctx.on_cleanup(lambda: _delete_group(ctx, ec, group_id), holds_earlier=True)
    group = _poll(ctx, lambda: _group(ec, group_id),
                  lambda g: g is not None and g["Status"] in ("available", "create-failed"),
                  f"replication group {group_id} becoming available", _CREATE_WAIT_S)
    assert group["Status"] == "available", f"the replication group ended {group['Status']!r}"
    arn = group["ARN"]
    assert re.fullmatch(
        rf"arn:aws:elasticache:{re.escape(ctx.region)}:{ctx.account}:replicationgroup:{re.escape(group_id)}",
        arn,
    ), f"the replication group's ARN does not name its Region, account and id: {len(arn)} characters"

    made = cw.create_resource_metrics_configuration(
        ResourceArn=arn, MetricSelections=[{"IncludeMetrics": _FIRST}]
    )["ResourceMetricsConfiguration"]
    ctx.on_cleanup(_teardown(
        lambda: cw.delete_resource_metrics_configuration(ResourceArn=arn),
        "ResourceNotFoundException",
    ))
    assert (made["ResourceArn"], _selections(made)) == (arn, [sorted(_FIRST)]), (
        f"the create answered selections {_selections(made)!r}"
    )

    held = cw.get_resource_metrics_configuration(ResourceArn=arn)["ResourceMetricsConfiguration"]
    assert (held["ResourceArn"], _selections(held)) == (arn, [sorted(_FIRST)]), (
        f"Get after the create returned selections {_selections(held)!r}"
    )
    assert held["CreatedAt"] == made["CreatedAt"], (
        f"Get reports CreatedAt {held['CreatedAt']!r}, the create {made['CreatedAt']!r}"
    )

    second = {"ResourceArn": arn, "MetricSelections": [{"IncludeMetrics": _SECOND}]}
    code, message = _refusal(lambda: cw.create_resource_metrics_configuration(**second))
    assert code == "ConflictException", f"the second create on a configured group answered {code!r}"
    assert message.replace(arn, "<arn>", 1) == "Resource with ARN '<arn>' already exists", (
        f"the second create on a configured group answered the message {message.replace(arn, '<arn>')!r}"
    )

    kept = cw.get_resource_metrics_configuration(ResourceArn=arn)["ResourceMetricsConfiguration"]
    assert (_selections(kept), kept["UpdatedAt"]) == ([sorted(_FIRST)], held["UpdatedAt"]), (
        f"the refused create left selections {_selections(kept)!r}, UpdatedAt {kept['UpdatedAt']!r}"
    )

    cw.delete_resource_metrics_configuration(ResourceArn=arn)
    code, message = _refusal(lambda: cw.get_resource_metrics_configuration(ResourceArn=arn))
    assert code == "ResourceNotFoundException", f"Get after the delete answered {code!r}"
    assert message.replace(arn, "<arn>", 1) == "Resource with ARN '<arn>' not found", (
        f"Get after the delete answered the message {message.replace(arn, '<arn>')!r}"
    )

    again = cw.create_resource_metrics_configuration(**second)["ResourceMetricsConfiguration"]
    assert _selections(again) == [sorted(_SECOND)], (
        f"the create after the delete answered selections {_selections(again)!r}"
    )
    now = cw.get_resource_metrics_configuration(ResourceArn=arn)["ResourceMetricsConfiguration"]
    assert (now["ResourceArn"], _selections(now)) == (arn, [sorted(_SECOND)]), (
        f"Get after the repeated create returned selections {_selections(now)!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
