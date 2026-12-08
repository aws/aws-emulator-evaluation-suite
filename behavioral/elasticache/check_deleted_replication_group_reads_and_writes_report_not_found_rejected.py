"""deleted-replication-group-reads-and-writes-report-not-found-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deleted-replication-group-reads-and-writes-report-not-found-rejected"
GROUP = "lifecycle"
SERVICES = ["elasticache"]

_ARN = re.compile(r"^arn:aws[a-z-]*:elasticache:[a-z0-9-]+:\d{12}:replicationgroup:[a-z0-9-]+$")


def _budget(ctx, share: float, cap: float) -> float:
    left = ctx.time_left()
    return min(cap, left * share) if left is not None else cap


def _rg_or_none(ec, rg_id: str):
    """The group's description, or None once DescribeReplicationGroups reports it not found."""
    try:
        return ec.describe_replication_groups(ReplicationGroupId=rg_id)["ReplicationGroups"][0]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ReplicationGroupNotFoundFault":
            return None
        raise


def _until(read, done, budget_s: float, what: str):
    """Read until ``done(value)``, backing off from 2 s to 15 s; raise at the deadline."""
    deadline = time.monotonic() + budget_s
    delay = 2.0
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached in {budget_s:.0f}s; last read {value!r}")
        time.sleep(delay)
        delay = min(delay * 1.5, 15.0)


def _refusal(fn, rg_id: str):
    """(code, message with the group id masked as <id>, HTTP status) of the ClientError ``fn``
    raises; a success raises."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        message = (err.get("Message") or "").replace(rg_id, "<id>")
        return err["Code"], message, exc.response["ResponseMetadata"]["HTTPStatusCode"]
    raise AssertionError(f"expected a refusal, the call returned {result!r}")


def _drop_group(ec, rg_id: str, budget_s: float) -> None:
    """Delete the group if it still exists and wait until it is reported not found."""
    current = _rg_or_none(ec, rg_id)
    if current is None:
        return
    if current["Status"] != "deleting":
        _until(lambda: _rg_or_none(ec, rg_id), lambda g: g is None or g["Status"] in ("available", "create-failed"),
               budget_s, "a deletable status")
        try:
            ec.delete_replication_group(ReplicationGroupId=rg_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ReplicationGroupNotFoundFault":
                raise
    _until(lambda: _rg_or_none(ec, rg_id), lambda g: g is None, budget_s, "replication group gone")


def _drop_subnet_group(ec, name: str) -> None:
    try:
        ec.delete_cache_subnet_group(CacheSubnetGroupName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "CacheSubnetGroupNotFoundFault":
            raise


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Once a replication group's delete completes, DescribeReplicationGroups, ModifyReplicationGroup
    and DeleteReplicationGroup on its id each answer 404 ReplicationGroupNotFoundFault and the
    account listing no longer holds it, though Modify worked on the same id while it was live."""
    ec = ctx.client("elasticache")
    net = ctx.network()
    subnet_group = ctx.unique_name("sim2real-dlsg-")
    rg_id = ctx.unique_name("sim2real-dlrg-")
    tag = [{"Key": "sim2real", "Value": CHECK}]

    ec.create_cache_subnet_group(
        CacheSubnetGroupName=subnet_group,
        CacheSubnetGroupDescription="sim2real deleted replication group subnets",
        SubnetIds=net.subnet_ids[:2],
        Tags=tag,
    )
    ctx.on_cleanup(lambda: _drop_subnet_group(ec, subnet_group))

    created = ec.create_replication_group(
        ReplicationGroupId=rg_id,
        ReplicationGroupDescription="sim2real deleted replication group",
        Engine="valkey",
        CacheNodeType="cache.t4g.micro",
        NumCacheClusters=1,
        CacheSubnetGroupName=subnet_group,
        TransitEncryptionEnabled=True,
        Tags=tag,
    )["ReplicationGroup"]
    ctx.on_cleanup(lambda: _drop_group(ec, rg_id, _budget(ctx, 0.9, 900.0)))
    assert created["ReplicationGroupId"] == rg_id, f"CreateReplicationGroup answered {created['ReplicationGroupId']!r}"
    assert _ARN.match(created["ARN"]), f"replication group ARN has an unexpected shape: {created['ARN']!r}"
    assert created["Status"] == "creating", f"CreateReplicationGroup answered Status {created['Status']!r}"

    live = _until(lambda: _rg_or_none(ec, rg_id), lambda g: g is not None and g["Status"] == "available",
                  _budget(ctx, 0.5, 1200.0), "replication group available")
    assert live["ARN"] == created["ARN"], "DescribeReplicationGroups names another ARN than the create"

    # Positive control: the same id accepts a write while the group exists.
    ec.modify_replication_group(
        ReplicationGroupId=rg_id,
        ReplicationGroupDescription="sim2real deleted replication group, renamed",
        ApplyImmediately=True,
    )
    renamed = _until(
        lambda: _rg_or_none(ec, rg_id),
        lambda g: g["Status"] == "available" and g["Description"].endswith("renamed"),
        _budget(ctx, 0.3, 600.0), "modified description applied",
    )
    assert renamed["Description"] == "sim2real deleted replication group, renamed", (
        f"description after ModifyReplicationGroup is {renamed['Description']!r}"
    )

    deleting = ec.delete_replication_group(ReplicationGroupId=rg_id)["ReplicationGroup"]
    assert deleting["Status"] == "deleting", f"DeleteReplicationGroup answered Status {deleting['Status']!r}"
    _until(lambda: _rg_or_none(ec, rg_id), lambda g: g is None, _budget(ctx, 0.6, 900.0), "replication group gone")

    got = _refusal(lambda: ec.describe_replication_groups(ReplicationGroupId=rg_id), rg_id)
    assert got == ("ReplicationGroupNotFoundFault", "ReplicationGroup <id> not found.", 404), (
        f"DescribeReplicationGroups on the deleted id answered {got!r}"
    )
    got = _refusal(lambda: ec.modify_replication_group(
        ReplicationGroupId=rg_id, ReplicationGroupDescription="sim2real after delete", ApplyImmediately=True,
    ), rg_id)
    assert got == ("ReplicationGroupNotFoundFault", "Replication group '<id>' not found", 404), (
        f"ModifyReplicationGroup on the deleted id answered {got!r}"
    )
    got = _refusal(lambda: ec.delete_replication_group(ReplicationGroupId=rg_id), rg_id)
    assert got == ("ReplicationGroupNotFoundFault", "Specified replication group does not exist", 404), (
        f"a second DeleteReplicationGroup answered {got!r}"
    )

    listed = [
        g["ReplicationGroupId"]
        for page in ec.get_paginator("describe_replication_groups").paginate()
        for g in page["ReplicationGroups"]
    ]
    assert rg_id not in listed, "the deleted replication group is still in the account listing"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
