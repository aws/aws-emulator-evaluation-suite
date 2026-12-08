"""snapshot-deleted-name-describes-empty-and-refuses-delete."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "snapshot-deleted-name-describes-empty-and-refuses-delete"
GROUP = "snapshot"
SERVICES = ["elasticache"]

_TAGS = [{"Key": "sim2real", "Value": CHECK}]


def _budget(ctx, want: float) -> float:
    left = ctx.time_left()
    return want if left is None else max(30.0, min(want, left - 120.0))


def _refusal(fn, name):
    """(code, message) of the error ``fn`` raises, ``name`` masked as <name>; an unexpected
    success raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], (err.get("Message") or "").replace(name, "<name>")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _until(read, done, budget_s, what):
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached in {budget_s:.0f}s; last read {value!r}")
        time.sleep(2)


def _cluster_status(ec, cluster_id):
    try:
        found = ec.describe_cache_clusters(CacheClusterId=cluster_id)["CacheClusters"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "CacheClusterNotFound":
            return "gone"
        raise
    return found[0]["CacheClusterStatus"]


def _remove_cluster(ec, cluster_id, budget_s=1200.0):
    if _cluster_status(ec, cluster_id) == "gone":
        return
    try:
        ec.delete_cache_cluster(CacheClusterId=cluster_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "InvalidCacheClusterState":
            raise
        # Still creating or snapshotting: wait until it settles, then delete once.
        _until(lambda: _cluster_status(ec, cluster_id), lambda s: s in ("available", "gone"),
               budget_s, "cluster settle before delete")
        if _cluster_status(ec, cluster_id) != "gone":
            ec.delete_cache_cluster(CacheClusterId=cluster_id)
    _until(lambda: _cluster_status(ec, cluster_id), lambda s: s == "gone",
           budget_s, "cluster deletion")


def _remove_snapshot(ec, name):
    try:
        ec.delete_snapshot(SnapshotName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "SnapshotNotFoundFault":
            raise


def _remove_subnet_group(ec, name):
    try:
        ec.delete_cache_subnet_group(CacheSubnetGroupName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "CacheSubnetGroupNotFoundFault":
            raise


def _named(ec, name):
    return ec.describe_snapshots(SnapshotName=name)["Snapshots"]


def _cluster_snapshots(ec, cluster_id):
    return {
        s["SnapshotName"]
        for page in ec.get_paginator("describe_snapshots").paginate(CacheClusterId=cluster_id)
        for s in page["Snapshots"]
    }


@tags("axis:happy-path", "cap:c1", "cap:c4", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """After DeleteSnapshot completes, DescribeSnapshots by the deleted name answers an empty list
    rather than an error, the cluster's own listing drops it, and a second delete is refused."""
    ec = ctx.client("elasticache")
    subnet_group = ctx.unique_name("sim2real-snapdel-sg-")
    ec.create_cache_subnet_group(
        CacheSubnetGroupName=subnet_group, CacheSubnetGroupDescription="snapshot delete subnets",
        SubnetIds=ctx.network().subnet_ids[:2], Tags=_TAGS,
    )
    ctx.on_cleanup(lambda: _remove_subnet_group(ec, subnet_group))

    cluster_id = ctx.unique_name("sim2real-snapdel-")
    cluster = ec.create_cache_cluster(
        CacheClusterId=cluster_id, Engine="redis", CacheNodeType="cache.t3.micro",
        NumCacheNodes=1, CacheSubnetGroupName=subnet_group, SnapshotRetentionLimit=0, Tags=_TAGS,
    )["CacheCluster"]
    ctx.on_cleanup(lambda: _remove_cluster(ec, cluster_id))
    assert re.fullmatch(
        rf"arn:aws[a-z-]*:elasticache:{re.escape(ctx.region)}:\d{{12}}:cluster:{re.escape(cluster_id)}",
        cluster.get("ARN", ""),
    ), f"CreateCacheCluster returned an ARN of unexpected shape: {cluster.get('ARN')!r}"
    _until(lambda: _cluster_status(ec, cluster_id), lambda s: s == "available",
           _budget(ctx, 1200.0), "cluster available")

    snap = ctx.unique_name("sim2real-snapdel-s-")
    made = ec.create_snapshot(CacheClusterId=cluster_id, SnapshotName=snap, Tags=_TAGS)["Snapshot"]
    ctx.on_cleanup(lambda: _remove_snapshot(ec, snap))
    assert re.fullmatch(
        rf"arn:aws[a-z-]*:elasticache:{re.escape(ctx.region)}:\d{{12}}:snapshot:{re.escape(snap)}",
        made.get("ARN", ""),
    ), f"CreateSnapshot returned an ARN of unexpected shape: {made.get('ARN')!r}"
    live = _until(lambda: _named(ec, snap),
                  lambda s: len(s) == 1 and s[0]["SnapshotStatus"] == "available",
                  _budget(ctx, 900.0), "snapshot available")
    assert (live[0]["CacheClusterId"], live[0]["SnapshotSource"]) == (cluster_id, "manual"), (
        f"the live snapshot names cluster/source {live[0].get('CacheClusterId')!r}/"
        f"{live[0].get('SnapshotSource')!r}"
    )

    listed = _cluster_snapshots(ec, cluster_id)
    assert snap in listed, f"the cluster's listing of {len(listed)} snapshot(s) omits the live one"

    deleting = ec.delete_snapshot(SnapshotName=snap)["Snapshot"]
    assert deleting["SnapshotName"] == snap, f"DeleteSnapshot answered for {deleting['SnapshotName']!r}"
    assert deleting["SnapshotStatus"] == "deleting", (
        f"DeleteSnapshot answered status {deleting['SnapshotStatus']!r}"
    )

    gone = _until(lambda: _named(ec, snap), lambda s: s == [], _budget(ctx, 600.0),
                  "deleted snapshot absent from a by-name read")
    assert gone == [], f"a by-name read of the deleted snapshot answered {gone!r}"
    for _ in range(2):
        again = _named(ec, snap)
        assert again == [], f"a later by-name read of the deleted snapshot answered {again!r}"

    by_cluster = _cluster_snapshots(ec, cluster_id)
    assert snap not in by_cluster, f"the cluster's listing still holds the deleted snapshot: {by_cluster!r}"

    second = _refusal(lambda: ec.delete_snapshot(SnapshotName=snap), snap)
    assert second == ("SnapshotNotFoundFault", "Snapshot with name <name> not found"), (
        f"a second delete of the snapshot answered {second!r}"
    )

    _remove_cluster(ec, cluster_id, budget_s=_budget(ctx, 1200.0))


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
