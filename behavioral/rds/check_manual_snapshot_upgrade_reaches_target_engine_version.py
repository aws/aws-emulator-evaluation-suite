"""manual-snapshot-upgrade-reaches-target-engine-version."""
from __future__ import annotations

import re
import secrets
import string
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "manual-snapshot-upgrade-reaches-target-engine-version"
GROUP = "snapshots"
SERVICES = ["rds"]

_ENGINE = "mariadb"
_CLASS = "db.t4g.micro"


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


def _vkey(version: str) -> tuple:
    return tuple(int(p) if p.isdigit() else 0 for p in version.split("."))


def _wait(ctx, read, done, what: str, cap_s: float = 1500.0):
    """Poll ``read()`` until ``done`` holds, backing off from 2 s, within the check's time left."""
    left = ctx.time_left()
    budget = max(120.0, min(cap_s, (left if left is not None else cap_s) - 300.0))
    deadline = time.monotonic() + budget
    delay = 2.0
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached within {budget:.0f}s; last read {value!r}")
        time.sleep(delay)
        delay = min(delay * 1.6, 30.0)


def _pick_versions(rds) -> tuple[str, str]:
    """A source version orderable on the smallest class and its nearest same-major target."""
    pages = rds.get_paginator("describe_db_engine_versions").paginate(Engine=_ENGINE)
    versions = [v for page in pages for v in page["DBEngineVersions"]]
    assert versions, f"DescribeDBEngineVersions listed no {_ENGINE} versions"
    newest_family = max(versions, key=lambda v: _vkey(v["EngineVersion"]))["DBParameterGroupFamily"]
    family = sorted(
        (v for v in versions if v["DBParameterGroupFamily"] == newest_family),
        key=lambda v: _vkey(v["EngineVersion"]),
    )
    for v in family:
        targets = sorted(
            (t["EngineVersion"] for t in v.get("ValidUpgradeTarget", [])
             if not t.get("IsMajorVersionUpgrade")
             and _vkey(t["EngineVersion"]) > _vkey(v["EngineVersion"])),
            key=_vkey,
        )
        if not targets:
            continue
        offered = rds.describe_orderable_db_instance_options(
            Engine=_ENGINE, EngineVersion=v["EngineVersion"], DBInstanceClass=_CLASS
        )["OrderableDBInstanceOptions"]
        if offered:
            return v["EngineVersion"], targets[0]
    raise AssertionError(
        f"no {newest_family} version orderable on {_CLASS} has a same-major upgrade target"
    )


def _snapshot(rds, snap: str) -> dict:
    return rds.describe_db_snapshots(DBSnapshotIdentifier=snap)["DBSnapshots"][0]


def _instance_status(rds, ident: str):
    """The instance's status, or None once it is gone."""
    try:
        return rds.describe_db_instances(DBInstanceIdentifier=ident)["DBInstances"][0][
            "DBInstanceStatus"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "DBInstanceNotFound":
            return None
        raise


def _drop_instance(rds, ctx, ident: str) -> None:
    """Delete the instance with no final snapshot and wait until it is gone."""
    status = _instance_status(rds, ident)
    if status is None:
        return
    if status != "deleting":
        rds.delete_db_instance(
            DBInstanceIdentifier=ident, SkipFinalSnapshot=True, DeleteAutomatedBackups=True
        )
    _wait(ctx, lambda: _instance_status(rds, ident), lambda s: s is None,
          f"deletion of {ident}", cap_s=1200.0)


def _snapshot_gone(rds, snap: str) -> bool:
    """True once a read of ``snap`` answers DBSnapshotNotFound."""
    try:
        rds.describe_db_snapshots(DBSnapshotIdentifier=snap)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "DBSnapshotNotFound":
            return True
        raise
    return False


def _drop_snapshot(rds, ctx, snap: str) -> None:
    """Delete the manual snapshot once no upgrade or copy holds it."""
    _wait(ctx, lambda: _snapshot(rds, snap)["Status"], lambda s: s == "available",
          f"snapshot {snap} settling before delete", cap_s=1200.0)
    rds.delete_db_snapshot(DBSnapshotIdentifier=snap)


@tags("axis:happy-path", "cap:c1", "cap:c4", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A manual snapshot upgraded with ModifyDBSnapshot ends available at the target engine version,
    keeps its ARN, type and source instance, lists at that version, and is gone once deleted.
    """
    rds = ctx.client("rds")
    tag = [{"Key": "sim2real", "Value": CHECK}]
    source, target = _pick_versions(rds)

    net = ctx.network()
    assert len(net.subnet_ids) >= 2, f"the network has {len(net.subnet_ids)} subnet(s), need two"
    group = ctx.unique_name("sim2real-snapup-sng-")
    rds.create_db_subnet_group(
        DBSubnetGroupName=group,
        DBSubnetGroupDescription="sim2real snapshot upgrade subnets",
        SubnetIds=net.subnet_ids[:2],
        Tags=tag,
    )
    ctx.on_cleanup(_teardown(lambda: rds.delete_db_subnet_group(DBSubnetGroupName=group),
                             "DBSubnetGroupNotFoundFault"))

    ident = ctx.unique_name("sim2real-snapup-db-")
    password = "".join(secrets.choice(string.ascii_letters + string.digits) for _ in range(24))
    rds.create_db_instance(
        DBInstanceIdentifier=ident,
        DBInstanceClass=_CLASS,
        Engine=_ENGINE,
        EngineVersion=source,
        AllocatedStorage=20,
        StorageType="gp3",
        MasterUsername="dbowner",
        MasterUserPassword=password,
        DBSubnetGroupName=group,
        BackupRetentionPeriod=0,
        MultiAZ=False,
        PubliclyAccessible=False,
        DeletionProtection=False,
        AutoMinorVersionUpgrade=False,
        Tags=tag,
    )
    ctx.on_cleanup(lambda i=ident: _drop_instance(rds, ctx, i))
    _wait(ctx, lambda: _instance_status(rds, ident), lambda s: s == "available",
          f"instance {ident} available")

    snap = ctx.unique_name("sim2real-snapup-snap-")
    rds.create_db_snapshot(DBSnapshotIdentifier=snap, DBInstanceIdentifier=ident, Tags=tag)
    ctx.on_cleanup(_teardown(lambda s=snap: _drop_snapshot(rds, ctx, s), "DBSnapshotNotFound"))
    before = _wait(ctx, lambda: _snapshot(rds, snap), lambda s: s["Status"] == "available",
                   f"snapshot {snap} available")
    assert before["EngineVersion"] == source, (
        f"the snapshot of a {source} instance reports engine version {before['EngineVersion']!r}"
    )
    arn_form = rf"arn:aws[a-z-]*:rds:{re.escape(ctx.region)}:{ctx.account}:snapshot:{re.escape(snap)}"
    assert re.fullmatch(arn_form, before["DBSnapshotArn"]), (
        f"the snapshot ARN {before['DBSnapshotArn']!r} is not of the form "
        f"arn:<partition>:rds:<region>:<account>:snapshot:{snap}"
    )

    out = rds.modify_db_snapshot(DBSnapshotIdentifier=snap, EngineVersion=target)["DBSnapshot"]
    assert out["DBSnapshotIdentifier"] == snap, (
        f"ModifyDBSnapshot answered for {out.get('DBSnapshotIdentifier')!r}, not {snap!r}"
    )
    assert out["DBSnapshotArn"] == before["DBSnapshotArn"], "ModifyDBSnapshot changed the ARN"
    assert out["Engine"] == _ENGINE, f"ModifyDBSnapshot reported engine {out['Engine']!r}"

    after = _wait(ctx, lambda: _snapshot(rds, snap),
                  lambda s: s["Status"] == "available" and s["EngineVersion"] == target,
                  f"snapshot {snap} available at {target}")
    assert after["SnapshotType"] == "manual", f"snapshot type became {after['SnapshotType']!r}"
    assert after["DBInstanceIdentifier"] == ident, (
        f"the upgraded snapshot names source instance {after['DBInstanceIdentifier']!r}, "
        f"expected {ident!r}"
    )
    assert after["DBSnapshotArn"] == before["DBSnapshotArn"], "the upgrade changed the ARN"
    assert after["AllocatedStorage"] == before["AllocatedStorage"], (
        f"allocated storage moved from {before['AllocatedStorage']!r} "
        f"to {after['AllocatedStorage']!r}"
    )

    listed = [
        s for page in rds.get_paginator("describe_db_snapshots").paginate(
            DBInstanceIdentifier=ident, SnapshotType="manual")
        for s in page["DBSnapshots"]
    ]
    mine = [s for s in listed if s["DBSnapshotIdentifier"] == snap]
    assert len(mine) == 1 and mine[0]["EngineVersion"] == target, (
        f"listing the instance's manual snapshots gave {[(s['DBSnapshotIdentifier'], s['EngineVersion']) for s in listed]!r}"
    )

    rds.delete_db_snapshot(DBSnapshotIdentifier=snap)
    # The bounded wait fails unless a read of the deleted snapshot answers DBSnapshotNotFound.
    _wait(ctx, lambda: _snapshot_gone(rds, snap), bool,
          f"snapshot {snap} gone", cap_s=600.0)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
