"""create-db-cluster-settings-read-back-member-by-member."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-db-cluster-settings-read-back-member-by-member"
GROUP = "cluster-settings"
SERVICES = ["neptune"]

_PORT = 8193
_RETENTION = 3
_BACKUP_WINDOW = "07:10-07:40"
_MAINTENANCE_WINDOW = "sun:10:15-sun:10:45"


def _left(ctx, fallback: float = 1500.0) -> float:
    left = ctx.time_left()
    return fallback if left is None else left


def _drop_subnet_group(neptune, name: str, ctx) -> None:
    """Delete the subnet group, waiting while a cluster that is still deleting holds it."""
    deadline = time.monotonic() + max(30.0, min(900.0, _left(ctx) - 30))
    delay = 2.0
    while True:
        try:
            neptune.delete_db_subnet_group(DBSubnetGroupName=name)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "DBSubnetGroupNotFoundFault":
                return
            if code != "InvalidDBSubnetGroupStateFault" or time.monotonic() > deadline:
                raise
        time.sleep(delay)
        delay = min(delay * 2, 30.0)


def _drop_cluster(neptune, cluster_id: str, ctx) -> None:
    """Delete the cluster without a final snapshot and wait until a describe no longer finds it."""
    deadline = time.monotonic() + max(60.0, min(1200.0, _left(ctx) - 60))
    delay = 2.0
    while True:
        try:
            neptune.delete_db_cluster(DBClusterIdentifier=cluster_id, SkipFinalSnapshot=True)
            break
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "DBClusterNotFoundFault":
                return
            if code != "InvalidDBClusterStateFault" or time.monotonic() > deadline:
                raise
        time.sleep(delay)
        delay = min(delay * 2, 30.0)
    while True:
        try:
            neptune.describe_db_clusters(DBClusterIdentifier=cluster_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "DBClusterNotFoundFault":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"cluster {cluster_id!r} was still present when cleanup ran out")
        time.sleep(delay)
        delay = min(delay * 2, 20.0)


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Every setting CreateDBCluster is given reads back unchanged from DescribeDBClusters once the
    cluster is available, with the mixed-case identifier stored in lower case.
    """
    neptune = ctx.client("neptune")
    net = ctx.network()

    default = neptune.describe_db_engine_versions(Engine="neptune", DefaultOnly=True)[
        "DBEngineVersions"
    ]
    assert len(default) == 1, f"expected one default neptune engine version, got {default!r}"
    version = default[0]["EngineVersion"]
    family = default[0]["DBParameterGroupFamily"]
    param_group = f"default.{family}"
    zones = list(net.availability_zones[:3])
    assert len(zones) == 3, f"the network offers {zones!r}, three zones are needed"

    group = ctx.unique_name("sim2real-np-cr-sng-").lower()
    neptune.create_db_subnet_group(
        DBSubnetGroupName=group,
        DBSubnetGroupDescription="sim2real cluster settings subnets",
        SubnetIds=net.subnet_ids,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda g=group: _drop_subnet_group(neptune, g, ctx))

    sent_id = ctx.unique_name("Sim2Real-NP-Cr-")
    cluster_id = sent_id.lower()
    sent_tags = [{"Key": "sim2real", "Value": CHECK}, {"Key": "sim2real-settings", "Value": sent_id}]
    neptune.create_db_cluster(
        DBClusterIdentifier=sent_id,
        Engine="neptune",
        EngineVersion=version,
        DBClusterParameterGroupName=param_group,
        DBSubnetGroupName=group,
        AvailabilityZones=zones,
        Port=_PORT,
        BackupRetentionPeriod=_RETENTION,
        PreferredBackupWindow=_BACKUP_WINDOW,
        PreferredMaintenanceWindow=_MAINTENANCE_WINDOW,
        CopyTagsToSnapshot=True,
        DeletionProtection=False,
        StorageEncrypted=True,
        EnableIAMDatabaseAuthentication=True,
        NetworkType="IPV4",
        Tags=sent_tags,
    )
    ctx.on_cleanup(lambda c=cluster_id: _drop_cluster(neptune, c, ctx))

    deadline = time.monotonic() + max(60.0, min(1200.0, _left(ctx) - 400))
    while True:
        got = neptune.describe_db_clusters(DBClusterIdentifier=cluster_id)["DBClusters"][0]
        if got["Status"] == "available":
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"cluster never became available; last status {got['Status']!r}")
        time.sleep(2)

    expected = {
        "DBClusterIdentifier": cluster_id,
        "Engine": "neptune",
        "EngineVersion": version,
        "DBClusterParameterGroup": param_group,
        "DBSubnetGroup": group,
        "Port": _PORT,
        "BackupRetentionPeriod": _RETENTION,
        "PreferredBackupWindow": _BACKUP_WINDOW,
        "PreferredMaintenanceWindow": _MAINTENANCE_WINDOW,
        "CopyTagsToSnapshot": True,
        "DeletionProtection": False,
        "StorageEncrypted": True,
        "IAMDatabaseAuthenticationEnabled": True,
        "NetworkType": "IPV4",
    }
    wrong = {k: (v, got.get(k)) for k, v in expected.items() if got.get(k) != v}
    assert not wrong, f"members read back differently (sent, read): {wrong!r}"
    assert sorted(got["AvailabilityZones"]) == sorted(zones), (
        f"AvailabilityZones read back {got['AvailabilityZones']!r}, sent {zones!r}"
    )

    arn = got["DBClusterArn"]
    assert re.fullmatch(
        rf"arn:aws[a-z-]*:rds:{re.escape(ctx.region)}:{ctx.account}:cluster:{re.escape(cluster_id)}", arn
    ), f"DBClusterArn {arn!r} does not name cluster {cluster_id!r} in this account and region"
    key = got.get("KmsKeyId", "")
    assert re.fullmatch(
        rf"arn:aws[a-z-]*:kms:{re.escape(ctx.region)}:{ctx.account}:key/[0-9a-f-]{{36}}", key
    ), f"an encrypted cluster reported KmsKeyId {key!r}, expected a key ARN in this account"

    tag_list = neptune.list_tags_for_resource(ResourceName=arn)["TagList"]
    absent = [t for t in sent_tags if t not in tag_list]
    assert not absent, f"sent tags {absent!r} missing from ListTagsForResource: {tag_list!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
