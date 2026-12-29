"""cluster-deferred-iam-auth-change-listed-pending-until-applied."""
from __future__ import annotations

import datetime
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'cluster-deferred-iam-auth-change-listed-pending-until-applied'
GROUP = 'cluster-modify'
SERVICES = ['rds']

_TAG = [{"Key": "sim2real", "Value": "deferred-iam-auth"}]


def _teardown(undo, *not_found: str):
    """A cleanup that raises unless ``undo`` succeeds or answers one of ``not_found``."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _left(ctx, reserve: float = 60.0) -> float:
    left = ctx.time_left()
    left = 1500.0 if left is None else left
    return max(5.0, left - reserve)


def _cluster(rds, ident: str) -> dict:
    return rds.describe_db_clusters(DBClusterIdentifier=ident)["DBClusters"][0]


def _poll(ctx, read, done, what: str, cap: float = 900.0) -> dict:
    """Read until ``done(value)``; back off from 2 s to 15 s and raise when the deadline passes."""
    deadline = time.monotonic() + min(cap, _left(ctx))
    pause, value = 2.0, None
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} never held; last read {value!r}")
        time.sleep(pause)
        pause = min(15.0, pause * 1.5)


def _drop_cluster(ctx, rds, ident: str) -> None:
    try:
        rds.delete_db_cluster(DBClusterIdentifier=ident, SkipFinalSnapshot=True)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "DBClusterNotFoundFault":
            return
        raise

    def gone() -> bool:
        try:
            _cluster(rds, ident)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "DBClusterNotFoundFault":
                return True
            raise
        return False

    _poll(ctx, gone, bool, f"deleted cluster {ident} disappearing", cap=900.0)


def _windows() -> tuple[str, str]:
    """A backup window and a maintenance window three days out, so nothing deferred runs here."""
    day = (datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(days=3))
    dow = day.strftime("%a").lower()
    return "03:00-03:30", f"{dow}:10:00-{dow}:10:30"


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """ModifyDBCluster with ApplyImmediately off leaves IAM auth unchanged and lists it in
    PendingModifiedValues, through an unrelated immediate change, until it is sent immediately.

    Reference: https://docs.aws.amazon.com/AmazonRDS/latest/AuroraUserGuide/Aurora.Modifying.html
    """
    rds = ctx.client("rds")
    net = ctx.network()
    zones = net.availability_zones[:2]
    assert len(zones) == 2, f"the run network spans {len(zones)} zone(s); an Aurora subnet group needs two"

    group = ctx.unique_name("sim2real-dfr-sn-")
    rds.create_db_subnet_group(
        DBSubnetGroupName=group, DBSubnetGroupDescription="sim2real deferred modification",
        SubnetIds=[net.subnets[z] for z in zones], Tags=_TAG,
    )
    ctx.on_cleanup(_teardown(lambda: rds.delete_db_subnet_group(DBSubnetGroupName=group),
                             "DBSubnetGroupNotFoundFault"))

    backup_window, maint_window = _windows()
    ident = ctx.unique_name("sim2real-dfr-")
    rds.create_db_cluster(
        DBClusterIdentifier=ident, Engine="aurora-postgresql", MasterUsername="dfradmin",
        MasterUserPassword="Dfr-" + ctx.unique_name("p")[-16:], DBSubnetGroupName=group,
        PreferredBackupWindow=backup_window, PreferredMaintenanceWindow=maint_window, Tags=_TAG,
    )
    ctx.on_cleanup(lambda: _drop_cluster(ctx, rds, ident))

    before = _poll(ctx, lambda: _cluster(rds, ident), lambda c: c["Status"] == "available",
                   f"cluster {ident} reaching available")
    assert before["IAMDatabaseAuthenticationEnabled"] is False, (
        f"a new cluster reported IAMDatabaseAuthenticationEnabled={before['IAMDatabaseAuthenticationEnabled']!r}"
    )
    assert not before.get("PendingModifiedValues"), (
        f"a new cluster already lists pending changes: {before.get('PendingModifiedValues')!r}"
    )

    answer = rds.modify_db_cluster(
        DBClusterIdentifier=ident, EnableIAMDatabaseAuthentication=True, ApplyImmediately=False,
    )["DBCluster"]
    assert answer.get("PendingModifiedValues") == {"IAMDatabaseAuthenticationEnabled": True}, (
        f"the deferred modification answered PendingModifiedValues={answer.get('PendingModifiedValues')!r}"
    )
    assert answer["IAMDatabaseAuthenticationEnabled"] is False, (
        f"the deferred modification already reports IAM auth as {answer['IAMDatabaseAuthenticationEnabled']!r}"
    )

    held = _poll(ctx, lambda: _cluster(rds, ident),
                 lambda c: c.get("PendingModifiedValues") == {"IAMDatabaseAuthenticationEnabled": True},
                 "DescribeDBClusters listing the deferred IAM auth change")
    for _ in range(2):
        again = _cluster(rds, ident)
        assert again["IAMDatabaseAuthenticationEnabled"] is False, (
            f"a deferred change took effect before any immediate modification: {again['IAMDatabaseAuthenticationEnabled']!r}"
        )
        assert again.get("PendingModifiedValues") == held["PendingModifiedValues"], (
            f"pending values moved on a read: {again.get('PendingModifiedValues')!r}"
        )
        time.sleep(2)

    rds.modify_db_cluster(DBClusterIdentifier=ident, BackupRetentionPeriod=2, ApplyImmediately=True)
    other = _poll(ctx, lambda: _cluster(rds, ident),
                  lambda c: c["Status"] == "available" and c["BackupRetentionPeriod"] == 2,
                  "the immediate backup retention change taking effect")
    assert other.get("PendingModifiedValues") == {"IAMDatabaseAuthenticationEnabled": True}, (
        f"an unrelated immediate change altered the pending list: {other.get('PendingModifiedValues')!r}"
    )
    assert other["IAMDatabaseAuthenticationEnabled"] is False, (
        f"an unrelated immediate change applied the deferred IAM auth change: {other['IAMDatabaseAuthenticationEnabled']!r}"
    )

    rds.modify_db_cluster(DBClusterIdentifier=ident, EnableIAMDatabaseAuthentication=True, ApplyImmediately=True)
    _poll(
        ctx, lambda: _cluster(rds, ident),
        lambda c: c["Status"] == "available" and c["IAMDatabaseAuthenticationEnabled"] is True
        and not c.get("PendingModifiedValues"),
        "the IAM auth change applying and leaving the pending list",
    )

if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
