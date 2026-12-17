"""cross-region-automated-backups-replication-start-list-stop."""
from __future__ import annotations

import re
import secrets
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "cross-region-automated-backups-replication-start-list-stop"
GROUP = "automated_backups"
SERVICES = ["rds"]

_RETENTION_DAYS = 3
_TAGS = [{"Key": "sim2real", "Value": "automated-backups-replication"}]


def _budget_s(ctx, cap_s: float) -> float:
    """A wait's length: cap_s, bounded by what the runner has left less a margin, floored at 5 s."""
    left = ctx.time_left()
    return cap_s if left is None else max(5.0, min(cap_s, left - 20.0))


def _poll(ctx, read, done, what: str, cap_s: float):
    """Call read() until done(value) holds; back off from 2 s to 30 s between reads."""
    deadline = time.monotonic() + _budget_s(ctx, cap_s)
    pause = 2.0
    last = None
    while True:
        last = read()
        if done(last):
            return last
        if time.monotonic() + pause > deadline:
            raise AssertionError(f"timed out waiting for {what}; last read: {last!r}")
        time.sleep(pause)
        pause = min(pause * 1.5, 30.0)


def _code_and_message(fn) -> tuple:
    """The (Error.Code, Error.Message) fn raises; an unexpected success raises with the answer."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response.get("Error", {})
        return err.get("Code"), err.get("Message")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _source_instance(rds, instance_id: str) -> dict:
    return rds.describe_db_instances(DBInstanceIdentifier=instance_id)["DBInstances"][0]


def _replicated_backup(rds_dest, backup_arn: str):
    """The destination's automated backup with backup_arn, or None once it reads not found."""
    try:
        found = rds_dest.describe_db_instance_automated_backups(
            DBInstanceAutomatedBackupsArn=backup_arn
        )["DBInstanceAutomatedBackups"]
    except ClientError as exc:
        if exc.response.get("Error", {}).get("Code") == "DBInstanceAutomatedBackupNotFound":
            return None
        raise
    assert len(found) == 1, f"a read by one replicated backup ARN returned {len(found)} backups"
    return found[0]


def _subnet_group(ctx, rds) -> str:
    """A DB subnet group over the run's network; its teardown waits until no instance holds it."""
    name = ctx.unique_name("sim2real-rds-abr-sng-")
    rds.create_db_subnet_group(
        DBSubnetGroupName=name,
        DBSubnetGroupDescription="sim2real automated backups replication",
        SubnetIds=ctx.network().subnet_ids,
        Tags=_TAGS,
    )

    def _drop() -> None:
        deadline = time.monotonic() + _budget_s(ctx, 600.0)
        pause = 2.0
        while True:
            try:
                rds.delete_db_subnet_group(DBSubnetGroupName=name)
                return
            except ClientError as exc:
                code = exc.response.get("Error", {}).get("Code")
                if code == "DBSubnetGroupNotFoundFault":
                    return
                if code != "InvalidDBSubnetGroupStateFault" or time.monotonic() > deadline:
                    raise
            time.sleep(pause)
            pause = min(pause * 2, 60.0)

    ctx.on_cleanup(_drop)
    return name


def _delete_instance(ctx, rds, instance_id: str) -> None:
    """Delete the instance and its automated backups, then poll until it reads not found."""
    deadline = time.monotonic() + _budget_s(ctx, 1200.0)
    pause = 2.0
    while True:
        try:
            rds.delete_db_instance(
                DBInstanceIdentifier=instance_id, SkipFinalSnapshot=True, DeleteAutomatedBackups=True
            )
            break
        except ClientError as exc:
            code = exc.response.get("Error", {}).get("Code")
            if code == "DBInstanceNotFound":
                return
            if code != "InvalidDBInstanceState" or time.monotonic() > deadline:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 60.0)
    pause = 2.0
    while True:
        try:
            status = _source_instance(rds, instance_id)["DBInstanceStatus"]
        except ClientError as exc:
            if exc.response.get("Error", {}).get("Code") == "DBInstanceNotFound":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"DB instance {instance_id} still {status!r} after its delete")
        time.sleep(pause)
        pause = min(pause * 1.5, 30.0)


def _end_replication(ctx, rds, rds_dest, instance_id: str, instance_arn: str, backup_arn: str):
    """Stop replication if the source still lists it, then delete the replicated backup until gone."""
    deadline = time.monotonic() + _budget_s(ctx, 900.0)
    try:
        listed = _source_instance(rds, instance_id).get("DBInstanceAutomatedBackupsReplications", [])
    except ClientError as exc:
        if exc.response.get("Error", {}).get("Code") != "DBInstanceNotFound":
            raise
        listed = []
    if any(r.get("DBInstanceAutomatedBackupsArn") == backup_arn for r in listed):
        rds_dest.stop_db_instance_automated_backups_replication(SourceDBInstanceArn=instance_arn)
    pause = 2.0
    while True:
        try:
            rds_dest.delete_db_instance_automated_backup(DBInstanceAutomatedBackupsArn=backup_arn)
            break
        except ClientError as exc:
            code = exc.response.get("Error", {}).get("Code")
            if code == "DBInstanceAutomatedBackupNotFound":
                return
            if code != "InvalidDBInstanceAutomatedBackupState" or time.monotonic() > deadline:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 60.0)
    pause = 2.0
    while True:
        backup = _replicated_backup(rds_dest, backup_arn)
        if backup is None:
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"replicated backup still {backup.get('Status')!r} after its delete")
        time.sleep(pause)
        pause = min(pause * 1.5, 30.0)


@tags("axis:happy-path", "cap:c1", "cap:c4", "concern:representation", "concern:negative-classes",
      "plane:control")
def run(ctx) -> None:
    """Automated backups of an unencrypted instance replicate to a second Region: Start there returns
    and lists the replicated backup, the source lists the replication until Stop empties it, a second
    Stop is refused as not replicating, and the retained replicated backup deletes to not found.
    """
    # The replica Region is a second Region by nature: us-east-1, or us-west-2 from us-east-1;
    # each takes backups replicated from the other.
    destination = "us-east-1" if ctx.region != "us-east-1" else "us-west-2"
    rds = ctx.client("rds")
    rds_dest = ctx.client("rds", region=destination)

    subnet_group = _subnet_group(ctx, rds)
    instance_id = ctx.unique_name("sim2real-rds-abr-")
    created = rds.create_db_instance(
        DBInstanceIdentifier=instance_id,
        Engine="postgres",
        DBInstanceClass="db.t4g.micro",
        AllocatedStorage=20,
        StorageType="gp2",
        StorageEncrypted=False,
        MultiAZ=False,
        PubliclyAccessible=False,
        BackupRetentionPeriod=1,
        DeletionProtection=False,
        MasterUsername="dbuser",
        MasterUserPassword=secrets.token_hex(16),
        DBSubnetGroupName=subnet_group,
        Tags=_TAGS,
    )["DBInstance"]
    instance_arn = created["DBInstanceArn"]
    ctx.on_cleanup(lambda: _delete_instance(ctx, rds, instance_id), holds_earlier=True)
    assert re.fullmatch(rf"arn:aws[a-z-]*:rds:{ctx.region}:\d{{12}}:db:{instance_id}", instance_arn), (
        f"CreateDBInstance returned an ARN of an unexpected shape: {instance_arn!r}"
    )

    source = _poll(
        ctx, lambda: _source_instance(rds, instance_id),
        lambda d: d["DBInstanceStatus"] == "available", f"{instance_id} to become available", 1200.0,
    )
    dbi_resource_id = source["DbiResourceId"]
    assert re.fullmatch(r"db-[A-Z0-9]+", dbi_resource_id), f"DbiResourceId shape: {dbi_resource_id!r}"
    assert source["StorageEncrypted"] is False, f"source StorageEncrypted: {source['StorageEncrypted']!r}"
    assert source.get("DBInstanceAutomatedBackupsReplications", []) == [], (
        f"a new instance already lists replications: {source['DBInstanceAutomatedBackupsReplications']!r}"
    )

    started = rds_dest.start_db_instance_automated_backups_replication(
        SourceDBInstanceArn=instance_arn, BackupRetentionPeriod=_RETENTION_DAYS, Tags=_TAGS
    )["DBInstanceAutomatedBackup"]
    backup_arn = started["DBInstanceAutomatedBackupsArn"]
    ctx.on_cleanup(
        lambda: _end_replication(ctx, rds, rds_dest, instance_id, instance_arn, backup_arn)
    )
    assert re.fullmatch(
        rf"arn:aws[a-z-]*:rds:{destination}:\d{{12}}:auto-backup:ab-[a-z0-9]+", backup_arn
    ), f"Start returned a replicated backup ARN of an unexpected shape: {backup_arn!r}"
    assert started["Status"] in ("pending", "replicating"), f"Start returned Status {started['Status']!r}"
    assert started["DBInstanceArn"] == instance_arn, f"Start DBInstanceArn: {started['DBInstanceArn']!r}"
    assert started["DbiResourceId"] == dbi_resource_id, f"Start DbiResourceId: {started['DbiResourceId']!r}"
    assert started["Region"] == ctx.region, f"Start Region was {started['Region']!r}, not the source's"
    assert started["BackupRetentionPeriod"] == _RETENTION_DAYS, (
        f"Start BackupRetentionPeriod: {started['BackupRetentionPeriod']!r}"
    )

    replicating = _poll(
        ctx, lambda: _replicated_backup(rds_dest, backup_arn),
        lambda b: b is not None and b["Status"] == "replicating",
        "the replicated backup to reach 'replicating'", 1200.0,
    )
    assert replicating["DBInstanceIdentifier"] == instance_id, (
        f"replicated backup names instance {replicating['DBInstanceIdentifier']!r}"
    )
    assert replicating["Region"] == ctx.region, f"replicated backup Region: {replicating['Region']!r}"
    assert replicating["BackupRetentionPeriod"] == _RETENTION_DAYS, (
        f"replicated backup BackupRetentionPeriod: {replicating['BackupRetentionPeriod']!r}"
    )
    assert replicating["Engine"] == "postgres", f"replicated backup Engine: {replicating['Engine']!r}"
    assert replicating["Encrypted"] is False, f"replicated backup Encrypted: {replicating['Encrypted']!r}"

    # The destination's unfiltered listing carries the replicated backup, naming its source.
    pages = rds_dest.get_paginator("describe_db_instance_automated_backups").paginate()
    own = [
        b for p in pages for b in p["DBInstanceAutomatedBackups"]
        if b["DBInstanceAutomatedBackupsArn"] == backup_arn
    ]
    assert len(own) == 1, f"the destination's listing holds {len(own)} entries for the replicated backup"
    assert own[0]["DBInstanceArn"] == instance_arn, f"listed DBInstanceArn: {own[0]['DBInstanceArn']!r}"
    assert own[0]["Status"] == "replicating", f"listed Status: {own[0]['Status']!r}"

    _poll(
        ctx, lambda: _source_instance(rds, instance_id).get("DBInstanceAutomatedBackupsReplications", []),
        lambda reps: [r["DBInstanceAutomatedBackupsArn"] for r in reps] == [backup_arn],
        "the source to list the replication", 300.0,
    )

    stopped = rds_dest.stop_db_instance_automated_backups_replication(
        SourceDBInstanceArn=instance_arn
    )["DBInstanceAutomatedBackup"]
    assert stopped.get("DBInstanceAutomatedBackupsArn") == backup_arn, (
        f"Stop returned replicated backup {stopped.get('DBInstanceAutomatedBackupsArn')!r}"
    )
    assert stopped.get("DBInstanceArn") == instance_arn, (
        f"Stop DBInstanceArn: {stopped.get('DBInstanceArn')!r}"
    )
    assert stopped.get("Region") == ctx.region, f"Stop Region: {stopped.get('Region')!r}"

    _poll(
        ctx, lambda: _source_instance(rds, instance_id).get("DBInstanceAutomatedBackupsReplications", []),
        lambda reps: reps == [], "the source's replication list to empty", 600.0,
    )

    code, message = _code_and_message(
        lambda: rds_dest.stop_db_instance_automated_backups_replication(SourceDBInstanceArn=instance_arn)
    )
    masked = (message or "").replace(instance_arn, "<arn>")
    assert (code, masked) == (
        "InvalidDBInstanceState", "DB Instance <arn> is not replicating to the current region."
    ), f"a second Stop answered {(code, masked)!r}"

    # Stopping keeps the replicated backup for its retention period.
    after_stop = _replicated_backup(rds_dest, backup_arn)
    assert after_stop is not None, "the replicated backup read not found right after Stop"
    assert after_stop.get("DBInstanceArn") == instance_arn, (
        f"after Stop the replicated backup names {after_stop.get('DBInstanceArn')!r}"
    )

    rds_dest.delete_db_instance_automated_backup(DBInstanceAutomatedBackupsArn=backup_arn)
    _poll(
        ctx, lambda: _replicated_backup(rds_dest, backup_arn), lambda b: b is None,
        "the deleted replicated backup to read DBInstanceAutomatedBackupNotFound", 600.0,
    )

    final = _source_instance(rds, instance_id)
    assert final.get("DBInstanceAutomatedBackupsReplications", []) == [], (
        f"source lists replications after the delete: {final['DBInstanceAutomatedBackupsReplications']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
