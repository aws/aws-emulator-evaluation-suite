"""source-regions-lists-origin-of-cross-region-cluster-snapshot-copy."""
from __future__ import annotations

import secrets
import time
from urllib.parse import urlparse

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "source-regions-lists-origin-of-cross-region-cluster-snapshot-copy"
GROUP = "cross-region"
SERVICES = ["rds"]

_ENGINE = "aurora-postgresql"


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


def _wait_for(ctx, probe, what: str, *, floor_s: float = 60.0):
    """Return the first truthy ``probe()``, reading at once and then backing off up to 20 s."""
    left = ctx.time_left()
    deadline = time.monotonic() + max(floor_s, (1500.0 if left is None else left) - 240.0)
    pause = 2.0
    while True:
        seen = probe()
        if seen:
            return seen
        if time.monotonic() > deadline:
            raise AssertionError(f"gave up waiting for {what}")
        time.sleep(pause)
        pause = min(pause * 1.5, 20.0)


def _remove_cluster(rds, cluster_id: str) -> None:
    """Delete the cluster, then wait until it is gone so the subnet group it holds can be deleted."""
    try:
        rds.delete_db_cluster(DBClusterIdentifier=cluster_id, SkipFinalSnapshot=True)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "DBClusterNotFoundFault":
            raise
    # Teardown runs under its own budget, so its wait is a fixed bound.
    stop = time.monotonic() + 900.0
    pause = 2.0
    while time.monotonic() < stop:
        try:
            rds.describe_db_clusters(DBClusterIdentifier=cluster_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "DBClusterNotFoundFault":
                return
            raise
        time.sleep(pause)
        pause = min(pause * 1.5, 20.0)
    raise AssertionError(f"cluster {cluster_id} still describes after its delete")


def _snapshot(rds, snapshot_id: str) -> dict:
    found = rds.describe_db_cluster_snapshots(DBClusterSnapshotIdentifier=snapshot_id)
    return found["DBClusterSnapshots"][0]


def _source_regions(rds, **kwargs) -> list:
    pages = rds.get_paginator("describe_source_regions").paginate(**kwargs)
    return [r for page in pages for r in page["SourceRegions"]]


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """DescribeSourceRegions in a destination Region lists the run's Region as an available source,
    and a cluster snapshot taken there copies into the destination, naming its source snapshot.

    Reference: https://docs.aws.amazon.com/AmazonRDS/latest/APIReference/API_DescribeSourceRegions.html
    Reference: https://docs.aws.amazon.com/AmazonRDS/latest/AuroraUserGuide/aurora-copy-snapshot.html
    """
    # The copy lands in one fixed second Region, never the run's own.
    destination = "us-east-1" if ctx.region != "us-east-1" else "us-west-2"
    rds = ctx.client("rds")
    rds_dest = ctx.client("rds", region=destination)

    listed = _source_regions(rds_dest, RegionName=ctx.region)
    assert [(r["RegionName"], r["Status"]) for r in listed] == [(ctx.region, "available")], (
        f"{destination} lists source Region(s) {[(r.get('RegionName'), r.get('Status')) for r in listed]!r} "
        f"for RegionName={ctx.region!r}, expected that Region alone and available"
    )
    endpoint = urlparse(listed[0].get("Endpoint") or "")
    labels = (endpoint.scheme, (endpoint.hostname or "").split(".")[:2])
    assert labels == ("https", ["rds", ctx.region]), (
        f"the source Region's endpoint {listed[0].get('Endpoint')!r} has scheme and leading "
        f"labels {labels!r}, expected https and rds.{ctx.region}"
    )
    everything = {r["RegionName"] for r in _source_regions(rds_dest)}
    assert ctx.region in everything, (
        f"the unfiltered source Regions of {destination} are {sorted(everything)!r}, "
        f"without {ctx.region!r}"
    )

    subnet_ids = ctx.network().subnet_ids
    assert len(subnet_ids) >= 2, f"the network has {len(subnet_ids)} subnet(s), a DB subnet group needs 2"
    group = ctx.unique_name("sim2real-srccopy-sng-")
    rds.create_db_subnet_group(
        DBSubnetGroupName=group,
        DBSubnetGroupDescription="sim2real subnets for a snapshot source cluster",
        SubnetIds=subnet_ids,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_teardown(lambda: rds.delete_db_subnet_group(DBSubnetGroupName=group),
                             "DBSubnetGroupNotFoundFault"))

    cluster_id = ctx.unique_name("sim2real-srccopy-")
    db_user = "appadmin"
    db_password = secrets.token_hex(16)
    rds.create_db_cluster(
        DBClusterIdentifier=cluster_id,
        Engine=_ENGINE,
        MasterUsername=db_user,
        MasterUserPassword=db_password,
        DBSubnetGroupName=group,
        StorageEncrypted=False,
        DeletionProtection=False,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda cid=cluster_id: _remove_cluster(rds, cid))
    _wait_for(
        ctx,
        lambda: rds.describe_db_clusters(DBClusterIdentifier=cluster_id)["DBClusters"][0]["Status"]
        == "available",
        f"cluster {cluster_id} to become available",
    )

    source_id = ctx.unique_name("sim2real-srccopy-snap-")
    made = rds.create_db_cluster_snapshot(
        DBClusterSnapshotIdentifier=source_id,
        DBClusterIdentifier=cluster_id,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["DBClusterSnapshot"]
    ctx.on_cleanup(_teardown(
        lambda sid=source_id: rds.delete_db_cluster_snapshot(DBClusterSnapshotIdentifier=sid),
        "DBClusterSnapshotNotFoundFault",
    ))
    source_arn = made["DBClusterSnapshotArn"]
    source = _wait_for(
        ctx,
        lambda: (s := _snapshot(rds, source_id))["Status"] == "available" and s,
        f"snapshot {source_id} to become available",
    )

    copy_id = ctx.unique_name("sim2real-srccopy-dst-")
    rds_dest.copy_db_cluster_snapshot(
        SourceDBClusterSnapshotIdentifier=source_arn,
        TargetDBClusterSnapshotIdentifier=copy_id,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_teardown(
        lambda cid=copy_id: rds_dest.delete_db_cluster_snapshot(DBClusterSnapshotIdentifier=cid),
        "DBClusterSnapshotNotFoundFault",
    ))
    copy = _wait_for(
        ctx,
        lambda: (s := _snapshot(rds_dest, copy_id))["Status"] == "available" and s,
        f"snapshot copy {copy_id} in {destination} to become available",
    )
    assert copy.get("SourceDBClusterSnapshotArn") == source_arn, (
        f"the copy names source snapshot {copy.get('SourceDBClusterSnapshotArn')!r}, "
        "expected the snapshot it was copied from"
    )
    assert copy["DBClusterSnapshotArn"].split(":")[3] == destination, (
        f"the copy's ARN is in Region {copy['DBClusterSnapshotArn'].split(':')[3]!r}, "
        f"expected {destination!r}"
    )
    echoed = (copy["Engine"], copy["EngineVersion"], copy["StorageEncrypted"], copy["SnapshotType"])
    assert echoed == (source["Engine"], source["EngineVersion"], False, "manual"), (
        f"the copy reads engine/version/encrypted/type {echoed!r}, expected "
        f"{(source['Engine'], source['EngineVersion'], False, 'manual')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
