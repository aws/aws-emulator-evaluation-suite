"""scaling-configuration-on-provisioned-cluster-rejected."""
from __future__ import annotations

import secrets
import string
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "scaling-configuration-on-provisioned-cluster-rejected"
GROUP = "cluster-modification"
SERVICES = ["rds"]

_ENGINE = "aurora-mysql"
_TAG = [{"Key": "sim2real", "Value": CHECK}]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _until(ctx, what: str, probe, cap_s: float = 1200.0):
    """Poll ``probe`` until it returns something truthy; back off from 2 s, raise at the deadline."""
    left = ctx.time_left()
    left = cap_s if left is None else max(30.0, min(cap_s, left - 120.0))
    deadline = time.monotonic() + left
    delay = 2.0
    while True:
        got = probe()
        if got:
            return got
        if time.monotonic() > deadline:
            raise AssertionError(f"timed out after {left:.0f}s waiting for {what}")
        time.sleep(delay)
        delay = min(delay * 2, 20.0)


def _drop_cluster(ctx, rds, ident: str) -> None:
    rds.delete_db_cluster(DBClusterIdentifier=ident, SkipFinalSnapshot=True)

    def absent():
        try:
            rds.describe_db_clusters(DBClusterIdentifier=ident)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "DBClusterNotFoundFault":
                return True
            raise
        return False

    _until(ctx, f"cluster {ident} to be deleted", absent)


def _refusal(fn):
    """``(code, message)`` of the refused call; a call that succeeds raises, quoting the reply."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _available(rds, cluster: str):
    found = rds.describe_db_clusters(DBClusterIdentifier=cluster)["DBClusters"]
    return [c for c in found if c["Status"] == "available"]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """ModifyDBCluster refuses ScalingConfiguration on a provisioned Aurora cluster, leaving it
    provisioned with no scaling info, while ServerlessV2ScalingConfiguration on it is accepted.

    Reference: https://docs.aws.amazon.com/AmazonRDS/latest/AuroraUserGuide/Aurora.Modifying.html
    """
    rds = ctx.client("rds")
    net = ctx.network(private=True)

    version = rds.describe_db_engine_versions(
        Engine=_ENGINE, DefaultOnly=True)["DBEngineVersions"][0]["EngineVersion"]

    subnets = ctx.unique_name("sim2real-scl-sn-").lower()
    rds.create_db_subnet_group(DBSubnetGroupName=subnets, DBSubnetGroupDescription="sim2real",
                               SubnetIds=net.private_subnet_ids, Tags=_TAG)
    ctx.on_cleanup(_teardown(lambda: rds.delete_db_subnet_group(DBSubnetGroupName=subnets),
                             "DBSubnetGroupNotFoundFault"))

    cluster = ctx.unique_name("sim2real-scl-cl-").lower()
    password = "".join(secrets.choice(string.ascii_letters + string.digits) for _ in range(20))
    created = rds.create_db_cluster(
        DBClusterIdentifier=cluster, Engine=_ENGINE, EngineVersion=version,
        MasterUsername="dbowner", MasterUserPassword=password, DBSubnetGroupName=subnets,
        BackupRetentionPeriod=1, DeletionProtection=False, Tags=_TAG,
    )["DBCluster"]
    ctx.on_cleanup(_teardown(lambda: _drop_cluster(ctx, rds, cluster), "DBClusterNotFoundFault"))
    assert created["EngineMode"] == "provisioned", (
        f"a cluster created with no EngineMode reports {created['EngineMode']!r}"
    )

    _until(ctx, "the cluster to become available", lambda: _available(rds, cluster))

    got = _refusal(lambda: rds.modify_db_cluster(
        DBClusterIdentifier=cluster, ApplyImmediately=True,
        ScalingConfiguration={"MinCapacity": 2, "MaxCapacity": 4, "AutoPause": False},
    ))
    assert got == ("InvalidParameterCombination",
                   ("You can only specify scaling configuration for an Aurora "
                    "Serverless v1 cluster.")), (
        f"ScalingConfiguration on a provisioned cluster gave {got!r}"
    )

    unchanged = _available(rds, cluster)
    assert unchanged, "the cluster left the available state after the refused modification"
    assert unchanged[0]["EngineMode"] == "provisioned", (
        f"the refused call changed the engine mode to {unchanged[0]['EngineMode']!r}"
    )
    assert "ScalingConfigurationInfo" not in unchanged[0], (
        f"the refused call left scaling info {unchanged[0]['ScalingConfigurationInfo']!r}"
    )

    rds.modify_db_cluster(
        DBClusterIdentifier=cluster, ApplyImmediately=True,
        ServerlessV2ScalingConfiguration={"MinCapacity": 0.5, "MaxCapacity": 2.0},
    )

    def scaled():
        rows = _available(rds, cluster)
        info = rows[0].get("ServerlessV2ScalingConfiguration", {}) if rows else {}
        return rows if (info.get("MinCapacity"), info.get("MaxCapacity")) == (0.5, 2.0) else None

    settled = _until(ctx, "the serverless v2 capacity range to apply", scaled)[0]
    assert settled["EngineMode"] == "provisioned", (
        f"setting the serverless v2 range changed the engine mode to {settled['EngineMode']!r}"
    )
    assert "ScalingConfigurationInfo" not in settled, (
        f"the cluster reports scaling info {settled['ScalingConfigurationInfo']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
