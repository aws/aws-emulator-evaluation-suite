"""serverless-v2-cluster-gets-engine-default-platform-version."""
from __future__ import annotations

import secrets
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "serverless-v2-cluster-gets-engine-default-platform-version"
GROUP = "serverless-v2"
SERVICES = ["rds"]

_ENGINE = "aurora-postgresql"
_MIN_ACU = 0.5
_MAX_ACU = 1.0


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


def _until(ctx, read, what: str, *, floor_s: float = 60.0):
    """Poll ``read()`` until it returns something truthy, backing off from 2 s to 20 s."""
    left = ctx.time_left()
    deadline = time.monotonic() + max(floor_s, (1500.0 if left is None else left) - 240.0)
    delay = 2.0
    while True:
        got = read()
        if got:
            return got
        if time.monotonic() > deadline:
            raise AssertionError(f"timed out waiting for {what}")
        time.sleep(delay)
        delay = min(delay * 1.5, 20.0)


def _cluster(rds, cluster_id: str) -> dict:
    return rds.describe_db_clusters(DBClusterIdentifier=cluster_id)["DBClusters"][0]


def _drop_cluster(rds, cluster_id: str) -> None:
    """Delete the cluster and wait until it no longer describes, so its subnet group can go."""
    try:
        rds.delete_db_cluster(DBClusterIdentifier=cluster_id, SkipFinalSnapshot=True)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "DBClusterNotFoundFault":
            raise
    # Teardown runs under its own budget, so its wait is a fixed bound.
    deadline = time.monotonic() + 900.0
    delay = 2.0
    while time.monotonic() < deadline:
        try:
            _cluster(rds, cluster_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "DBClusterNotFoundFault":
                return
            raise
        time.sleep(delay)
        delay = min(delay * 1.5, 20.0)
    raise AssertionError(f"cluster {cluster_id} still describes after its delete")


def _platform_versions(rds, **kwargs) -> list:
    pages = rds.get_paginator("describe_serverless_v2_platform_versions").paginate(**kwargs)
    return [v for page in pages for v in page["ServerlessV2PlatformVersions"]]


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A new Aurora Serverless v2 cluster runs the platform version the engine marks as default,
    and that version, described by its number, admits the cluster's capacity range.

    Reference: https://docs.aws.amazon.com/AmazonRDS/latest/AuroraUserGuide/aurora-serverless-v2-administration.html
    """
    rds = ctx.client("rds")
    subnet_ids = ctx.network().subnet_ids
    assert len(subnet_ids) >= 2, f"the network has {len(subnet_ids)} subnet(s), a DB subnet group needs 2"

    group = ctx.unique_name("sim2real-sv2pv-sng-")
    rds.create_db_subnet_group(
        DBSubnetGroupName=group,
        DBSubnetGroupDescription="sim2real subnets for a serverless v2 cluster",
        SubnetIds=subnet_ids,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_teardown(lambda: rds.delete_db_subnet_group(DBSubnetGroupName=group),
                             "DBSubnetGroupNotFoundFault"))

    cluster_id = ctx.unique_name("sim2real-sv2pv-")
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
        ServerlessV2ScalingConfiguration={"MinCapacity": _MIN_ACU, "MaxCapacity": _MAX_ACU},
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda cid=cluster_id: _drop_cluster(rds, cid))

    cluster = _until(
        ctx,
        lambda: (c := _cluster(rds, cluster_id))["Status"] == "available" and c,
        f"cluster {cluster_id} to become available",
    )
    scaling = cluster.get("ServerlessV2ScalingConfiguration") or {}
    assert (scaling.get("MinCapacity"), scaling.get("MaxCapacity")) == (_MIN_ACU, _MAX_ACU), (
        f"the cluster reports capacity {scaling!r}, expected {_MIN_ACU}..{_MAX_ACU} ACU"
    )
    version = cluster.get("ServerlessV2PlatformVersion")
    assert isinstance(version, str) and version, (
        f"the cluster reports ServerlessV2PlatformVersion {version!r}, expected a version number"
    )

    defaults = _platform_versions(rds, Engine=_ENGINE, DefaultOnly=True)
    assert [(d["Engine"], d["ServerlessV2PlatformVersion"], d["IsDefault"]) for d in defaults] == [
        (_ENGINE, version, True)
    ], (
        f"the {_ENGINE} default platform versions are "
        f"{[(d['Engine'], d['ServerlessV2PlatformVersion'], d['IsDefault']) for d in defaults]!r}, "
        f"expected exactly the cluster's version {version!r}"
    )

    named = _platform_versions(rds, Engine=_ENGINE, ServerlessV2PlatformVersion=version)
    assert len(named) == 1, f"describing platform version {version!r} returned {named!r}"
    info = named[0]
    assert (info["Engine"], info["ServerlessV2PlatformVersion"], info["Status"]) == (
        _ENGINE, version, "enabled"
    ), f"platform version {version!r} describes as {info!r}"
    support = info.get("ServerlessV2FeaturesSupport") or {}
    low, high = support.get("MinCapacity"), support.get("MaxCapacity")
    assert isinstance(low, float) and isinstance(high, float) and low <= _MIN_ACU < _MAX_ACU <= high, (
        f"platform version {version!r} supports capacity {support!r}, which does not admit the "
        f"cluster's {_MIN_ACU}..{_MAX_ACU} ACU"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
