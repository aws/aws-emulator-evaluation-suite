"""global-datastore-deleted-id-is-refused-and-primary-detaches."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "global-datastore-deleted-id-is-refused-and-primary-detaches"
GROUP = "global-datastore"
SERVICES = ["elasticache"]

# large-instance: a Global datastore accepts only large-and-above M5/R5-class nodes; m5.large is the smallest.
_NODE = "cache.m5.large"
_GONE = "GlobalReplicationGroupNotFoundFault"


def _window(ctx, want_s: float) -> float:
    """A wait no longer than ``want_s`` and short enough to leave the runner time for teardown."""
    left = ctx.time_left()
    return want_s if left is None else max(20.0, min(want_s, left - 300.0))


def _poll(read, ok, budget_s: float, what: str):
    """Read until ``ok(value)`` holds; raise naming ``what`` and the last value when time runs out."""
    deadline = time.monotonic() + budget_s
    pause = 2.0
    while True:
        value = read()
        if ok(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what}: not reached within {budget_s:.0f}s, last read {value!r}")
        time.sleep(pause)
        pause = min(pause * 2, 20.0)


def _refused(fn, mask: str):
    """(HTTP status, code, message with ``mask`` shown as <id>) of the error ``fn`` raises."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return (exc.response["ResponseMetadata"]["HTTPStatusCode"], err["Code"],
                (err.get("Message") or "").replace(mask, "<id>"))
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _rg_state(ec, rg_id: str):
    try:
        groups = ec.describe_replication_groups(ReplicationGroupId=rg_id)["ReplicationGroups"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ReplicationGroupNotFoundFault":
            return None
        raise
    return groups[0]


def _gds_state(ec, gid: str):
    """The datastore's description, or the not-found error code once it is gone."""
    try:
        found = ec.describe_global_replication_groups(
            GlobalReplicationGroupId=gid, ShowMemberInfo=True)["GlobalReplicationGroups"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == _GONE:
            return _GONE
        raise
    return found[0]


def _listed_ids(ec) -> set:
    pages = ec.get_paginator("describe_global_replication_groups").paginate()
    return {g["GlobalReplicationGroupId"] for p in pages for g in p["GlobalReplicationGroups"]}


def _drop_datastore(ec, gid: str, budget_s: float) -> None:
    """Delete the datastore, keeping its primary, and wait until a read no longer finds it."""
    deadline = time.monotonic() + budget_s
    pause = 2.0
    while True:
        state = _gds_state(ec, gid)
        if state == _GONE:
            return
        if state["Status"] in ("available", "primary-only"):
            try:
                ec.delete_global_replication_group(
                    GlobalReplicationGroupId=gid, RetainPrimaryReplicationGroup=True)
            except ClientError as exc:
                if exc.response["Error"]["Code"] not in (_GONE, "InvalidGlobalReplicationGroupState"):
                    raise
        if time.monotonic() > deadline:
            raise AssertionError(f"global datastore still present after {budget_s:.0f}s: {state!r}")
        time.sleep(pause)
        pause = min(pause * 2, 20.0)


def _drop_rg(ec, rg_id: str, budget_s: float) -> None:
    """Delete the replication group once it is settled, then wait until it is gone."""
    deadline = time.monotonic() + budget_s
    asked = False
    pause = 2.0
    while True:
        state = _rg_state(ec, rg_id)
        if state is None:
            return
        member = state.get("GlobalReplicationGroupInfo", {}).get("GlobalReplicationGroupId")
        if not asked and state["Status"] == "available" and not member:
            ec.delete_replication_group(ReplicationGroupId=rg_id)
            asked = True
        if time.monotonic() > deadline:
            raise AssertionError(f"replication group still present after {budget_s:.0f}s: {state['Status']!r}")
        time.sleep(pause)
        pause = min(pause * 2, 20.0)


def _drop_subnet_group(ec, name: str) -> None:
    try:
        ec.delete_cache_subnet_group(CacheSubnetGroupName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "CacheSubnetGroupNotFoundFault":
            raise


@tags("axis:rejection", "cap:c1", "cap:c4", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Once a Global datastore is deleted with its primary retained, reading or modifying its id is
    refused with 404 GlobalReplicationGroupNotFoundFault, the unfiltered listing drops it, and the
    primary replication group stays available with no datastore membership.

    Reference: https://docs.aws.amazon.com/AmazonElastiCache/latest/dg/Redis-Global-Datastores-Console.html
    """
    ec = ctx.client("elasticache")
    tag = [{"Key": "sim2real", "Value": CHECK}]

    subnets = ctx.unique_name("sim2real-gdsdel-sn-")
    ec.create_cache_subnet_group(
        CacheSubnetGroupName=subnets, CacheSubnetGroupDescription="global datastore primary",
        SubnetIds=ctx.network().subnet_ids[:2], Tags=tag,
    )
    ctx.on_cleanup(lambda name=subnets: _drop_subnet_group(ec, name))

    rg_id = ctx.unique_name("sim2real-gdsdel-")
    ec.create_replication_group(
        ReplicationGroupId=rg_id, ReplicationGroupDescription="global datastore primary",
        Engine="redis", CacheNodeType=_NODE, NumCacheClusters=1, AutomaticFailoverEnabled=False,
        CacheSubnetGroupName=subnets, SnapshotRetentionLimit=0, Tags=tag,
    )
    ctx.on_cleanup(lambda rid=rg_id: _drop_rg(ec, rid, _window(ctx, 1200.0)))
    _poll(lambda: (_rg_state(ec, rg_id) or {}).get("Status"), lambda s: s == "available",
          _window(ctx, 1200.0), "primary replication group available")

    made = ec.create_global_replication_group(
        GlobalReplicationGroupIdSuffix=ctx.unique_name("sim2real-gds-"),
        GlobalReplicationGroupDescription="first description", PrimaryReplicationGroupId=rg_id,
        Tags=tag,
    )["GlobalReplicationGroup"]
    gid = made["GlobalReplicationGroupId"]
    ctx.on_cleanup(lambda g=gid: _drop_datastore(ec, g, _window(ctx, 900.0)))

    live = _poll(lambda: _gds_state(ec, gid),
                 lambda s: s != _GONE and s["Status"] in ("primary-only", "available"),
                 _window(ctx, 900.0), "global datastore settled after create")
    assert live["Status"] == "primary-only", f"a datastore holding only its primary reads {live['Status']!r}"
    members = [(m["ReplicationGroupId"], m["ReplicationGroupRegion"], m["Role"]) for m in live["Members"]]
    assert members == [(rg_id, ctx.region, "PRIMARY")], f"the live datastore lists members {members!r}"
    joined = _poll(lambda: _rg_state(ec, rg_id),
                   lambda s: s["Status"] == "available"
                   and s.get("GlobalReplicationGroupInfo", {}).get("GlobalReplicationGroupId") == gid,
                   _window(ctx, 600.0), "primary reports its datastore membership")
    role = joined["GlobalReplicationGroupInfo"].get("GlobalReplicationGroupMemberRole")
    assert role == "PRIMARY", f"the primary reports datastore role {role!r}"
    assert gid in _listed_ids(ec), "the unfiltered listing omits the live datastore"

    # Positive control: the modify refused after the delete is accepted while the datastore lives.
    ec.modify_global_replication_group(
        GlobalReplicationGroupId=gid, ApplyImmediately=True,
        GlobalReplicationGroupDescription="second description")
    changed = _poll(lambda: _gds_state(ec, gid),
                    lambda s: s != _GONE and s["Status"] in ("primary-only", "available")
                    and s.get("GlobalReplicationGroupDescription") == "second description",
                    _window(ctx, 600.0), "datastore description changed")
    assert changed["GlobalReplicationGroupDescription"] == "second description", changed

    ec.delete_global_replication_group(GlobalReplicationGroupId=gid, RetainPrimaryReplicationGroup=True)
    _poll(lambda: _gds_state(ec, gid), lambda s: s == _GONE, _window(ctx, 900.0),
          "deleted datastore no longer found")

    read = _refused(lambda: ec.describe_global_replication_groups(
        GlobalReplicationGroupId=gid, ShowMemberInfo=True), gid)
    assert read == (404, _GONE, "Global Replication Group not found"), (
        f"a by-id read of the deleted datastore answered {read!r}"
    )
    assert gid not in _listed_ids(ec), "the unfiltered listing still holds the deleted datastore"

    dead = _refused(lambda: ec.modify_global_replication_group(
        GlobalReplicationGroupId=gid, ApplyImmediately=True,
        GlobalReplicationGroupDescription="third description"), gid)
    assert dead == (404, _GONE, "Global Replication Group not found"), (
        f"modifying the deleted datastore answered {dead!r}"
    )

    detached = _poll(lambda: _rg_state(ec, rg_id),
                     lambda s: s is not None and s["Status"] == "available"
                     and not s.get("GlobalReplicationGroupInfo", {}).get("GlobalReplicationGroupId"),
                     _window(ctx, 600.0), "retained primary available without membership")
    assert detached["ReplicationGroupId"] == rg_id, detached

    _drop_rg(ec, rg_id, _window(ctx, 1200.0))
    assert _rg_state(ec, rg_id) is None, "the primary replication group is still described after its delete"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
