"""point-in-time-cluster-restore-tags-round-trip."""
from __future__ import annotations

import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "point-in-time-cluster-restore-tags-round-trip"
GROUP = "restore"
SERVICES = ["rds"]

_ENGINE = "aurora-postgresql"
_FLOOR_S = 60.0


def _left(ctx, reserve: float) -> float:
    """Seconds a wait may take: what the runner leaves minus ``reserve``, never under the floor."""
    left = ctx.time_left()
    return _FLOOR_S if left is None else max(_FLOOR_S, left - reserve)


def _until(read, done, budget_s: float, what: str):
    """Read until ``done(value)``, backing off from 2 s to 20 s; raise naming ``what`` if it never holds."""
    deadline = time.monotonic() + budget_s
    pause = 2.0
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() + pause > deadline:
            raise AssertionError(f"{what} did not hold within {budget_s:.0f}s; last read {value!r}")
        time.sleep(pause)
        pause = min(20.0, pause * 1.6)


def _cluster(rds, ident: str):
    try:
        return rds.describe_db_clusters(DBClusterIdentifier=ident)["DBClusters"][0]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "DBClusterNotFoundFault":
            return None
        raise


def _tag_map(rds, arn: str) -> dict:
    return {t["Key"]: t["Value"] for t in rds.list_tags_for_resource(ResourceName=arn)["TagList"]}


def _drop_cluster(ctx, rds, ident: str) -> None:
    """Delete the cluster with no final snapshot and no retained backups, then wait until it is gone."""
    pause = 2.0
    for _ in range(10):
        try:
            rds.delete_db_cluster(
                DBClusterIdentifier=ident, SkipFinalSnapshot=True, DeleteAutomatedBackups=True
            )
            break
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "DBClusterNotFoundFault":
                return
            if code != "InvalidDBClusterStateFault":
                raise
            # A cluster still being created or modified refuses deletion until it settles.
            _until(lambda: _cluster(rds, ident), lambda c: c is None or c["Status"] == "available",
                   _left(ctx, 30), f"cluster {ident} settling before delete")
        time.sleep(pause)
        pause = min(30.0, pause * 2)
    _until(lambda: _cluster(rds, ident), lambda c: c is None, _left(ctx, 10), f"{ident} deleted")


def _drop_subnet_group(rds, name: str) -> None:
    pause = 2.0
    for attempt in range(8):
        try:
            rds.delete_db_subnet_group(DBSubnetGroupName=name)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "DBSubnetGroupNotFoundFault":
                return
            if code != "InvalidDBSubnetGroupStateFault" or attempt == 7:
                raise
        time.sleep(pause)
        pause = min(30.0, pause * 2)


def _restore(ctx, rds, target: str, source: str, subnet_group: str, sg: str, tag_list: list):
    """Restore ``source`` to its latest restorable time, retrying while no restorable time exists yet."""
    pause = 2.0
    for attempt in range(10):
        try:
            return rds.restore_db_cluster_to_point_in_time(
                DBClusterIdentifier=target,
                SourceDBClusterIdentifier=source,
                UseLatestRestorableTime=True,
                DBSubnetGroupName=subnet_group,
                VpcSecurityGroupIds=[sg],
                DeletionProtection=False,
                Tags=tag_list,
            )["DBCluster"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidRestoreFault" or attempt == 9:
                raise
        time.sleep(pause)
        pause = min(60.0, pause * 2)
    raise AssertionError("unreachable")


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A cluster restored to a point in time carries exactly the Tags its restore call named, not
    its source's, and AddTagsToResource and RemoveTagsFromResource then change only that cluster.

    Reference: https://docs.aws.amazon.com/AmazonRDS/latest/APIReference/API_RestoreDBClusterToPointInTime.html
    """
    rds = ctx.client("rds")
    net = ctx.network()
    assert len(net.subnet_ids) >= 2, f"the network offers {len(net.subnet_ids)} subnet(s), need 2"

    subnet_group = ctx.unique_name("sim2real-behav-pitrsn-")
    rds.create_db_subnet_group(
        DBSubnetGroupName=subnet_group,
        DBSubnetGroupDescription="point in time restore tags",
        SubnetIds=net.subnet_ids,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda: _drop_subnet_group(rds, subnet_group))

    versions = rds.describe_db_engine_versions(Engine=_ENGINE, DefaultOnly=True)["DBEngineVersions"]
    assert versions, f"no default {_ENGINE} version is offered in this Region"

    source = ctx.unique_name("sim2real-behav-pitrsrc-")
    source_tags = {"sim2real": CHECK, "role": "source"}
    rds.create_db_cluster(
        DBClusterIdentifier=source,
        Engine=_ENGINE,
        EngineVersion=versions[0]["EngineVersion"],
        MasterUsername="dbowner",
        MasterUserPassword=uuid.uuid4().hex,
        BackupRetentionPeriod=1,
        StorageEncrypted=False,
        DBSubnetGroupName=subnet_group,
        VpcSecurityGroupIds=[net.security_group_id],
        DeletionProtection=False,
        Tags=[{"Key": k, "Value": v} for k, v in source_tags.items()],
    )
    ctx.on_cleanup(lambda: _drop_cluster(ctx, rds, source))

    src = _until(lambda: _cluster(rds, source),
                 lambda c: c is not None and c["Status"] == "available" and c.get("LatestRestorableTime"),
                 _left(ctx, 900), f"source {source} available with a restorable time")
    source_arn = src["DBClusterArn"]

    restored = ctx.unique_name("sim2real-behav-pitrdst-")
    wanted = {"sim2real": CHECK, "team": "ledger", "stage": "restore-drill"}
    made = _restore(ctx, rds, restored, source, subnet_group, net.security_group_id,
                    [{"Key": k, "Value": v} for k, v in wanted.items()])
    ctx.on_cleanup(lambda: _drop_cluster(ctx, rds, restored))
    arn = made["DBClusterArn"]
    assert re.fullmatch(rf"arn:aws[a-z-]*:rds:{ctx.region}:{ctx.account}:cluster:{restored}", arn), (
        f"the restore answered an ARN of an unexpected shape for {restored!r}"
    )

    seen = _until(lambda: _tag_map(rds, arn), lambda t: t == wanted, 120,
                  "the restored cluster's tags matching the restore call")
    assert seen == wanted, f"restored cluster tags {seen!r}, expected {wanted!r}"

    _until(lambda: _cluster(rds, restored), lambda c: c is not None and c["Status"] == "available",
           _left(ctx, 600), f"restored cluster {restored} available")

    rds.add_tags_to_resource(ResourceName=arn, Tags=[{"Key": "tier", "Value": "restored"}])
    rds.remove_tags_from_resource(ResourceName=arn, TagKeys=["stage"])
    after = {"sim2real": CHECK, "team": "ledger", "tier": "restored"}
    seen = _until(lambda: _tag_map(rds, arn), lambda t: t == after, 120,
                  "the restored cluster's tags after one add and one remove")
    assert seen == after, f"restored cluster tags {seen!r} after the edit, expected {after!r}"

    untouched = _tag_map(rds, source_arn)
    assert untouched == source_tags, (
        f"editing the restored cluster's tags changed its source's to {untouched!r}, "
        f"expected {source_tags!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
