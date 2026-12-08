"""automated-snapshot-engine-version-upgrade-rejected."""
from __future__ import annotations

import secrets
import string
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "automated-snapshot-engine-version-upgrade-rejected"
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


def _error(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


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


def _drop_snapshot(rds, ctx, snap: str) -> None:
    """Delete the manual snapshot once no upgrade or copy holds it."""
    _wait(ctx, lambda: _snapshot(rds, snap)["Status"], lambda s: s == "available",
          f"snapshot {snap} settling before delete", cap_s=1200.0)
    rds.delete_db_snapshot(DBSnapshotIdentifier=snap)


def _automated(rds, ident: str) -> list:
    pages = rds.get_paginator("describe_db_snapshots").paginate(
        DBInstanceIdentifier=ident, SnapshotType="automated")
    return [s for page in pages for s in page["DBSnapshots"]]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """ModifyDBSnapshot refuses to upgrade an automated snapshot and leaves its engine version as is,
    while the same upgrade of a manual snapshot of the same instance is accepted and completes.
    """
    rds = ctx.client("rds")
    tag = [{"Key": "sim2real", "Value": CHECK}]
    source, target = _pick_versions(rds)

    net = ctx.network()
    assert len(net.subnet_ids) >= 2, f"the network has {len(net.subnet_ids)} subnet(s), need two"
    group = ctx.unique_name("sim2real-autosnap-sng-")
    rds.create_db_subnet_group(
        DBSubnetGroupName=group,
        DBSubnetGroupDescription="sim2real automated snapshot subnets",
        SubnetIds=net.subnet_ids[:2],
        Tags=tag,
    )
    ctx.on_cleanup(_teardown(lambda: rds.delete_db_subnet_group(DBSubnetGroupName=group),
                             "DBSubnetGroupNotFoundFault"))

    ident = ctx.unique_name("sim2real-autosnap-db-")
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
        BackupRetentionPeriod=1,
        MultiAZ=False,
        PubliclyAccessible=False,
        DeletionProtection=False,
        AutoMinorVersionUpgrade=False,
        Tags=tag,
    )
    ctx.on_cleanup(lambda i=ident: _drop_instance(rds, ctx, i))
    _wait(ctx, lambda: _instance_status(rds, ident), lambda s: s == "available",
          f"instance {ident} available")
    # A retention period above zero makes RDS take the instance's first automated backup.
    auto = _wait(ctx, lambda: [s for s in _automated(rds, ident) if s["Status"] == "available"],
                 bool, f"an available automated snapshot of {ident}")[0]
    auto_id = auto["DBSnapshotIdentifier"]
    assert auto["SnapshotType"] == "automated", (
        f"the automated listing returned a snapshot of type {auto['SnapshotType']!r}"
    )
    assert auto_id.startswith(f"rds:{ident}-"), (
        f"the automated snapshot is named {auto_id!r}, expected the form rds:{ident}-<timestamp>"
    )
    assert auto["EngineVersion"] == source, (
        f"the automated snapshot of a {source} instance is at {auto['EngineVersion']!r}"
    )

    manual = ctx.unique_name("sim2real-autosnap-snap-")
    rds.create_db_snapshot(DBSnapshotIdentifier=manual, DBInstanceIdentifier=ident, Tags=tag)
    ctx.on_cleanup(_teardown(lambda s=manual: _drop_snapshot(rds, ctx, s), "DBSnapshotNotFound"))
    _wait(ctx, lambda: _snapshot(rds, manual), lambda s: s["Status"] == "available",
          f"snapshot {manual} available")

    refused = _error(lambda: rds.modify_db_snapshot(DBSnapshotIdentifier=auto_id,
                                                    EngineVersion=target))
    assert refused == ("InvalidDBSnapshotState",
                       "RDS can't modify automated snapshots, shared snapshots, or public snapshots."), (
        f"upgrading automated snapshot to {target} gave {refused!r}"
    )
    still = _snapshot(rds, auto_id)
    assert (still["EngineVersion"], still["Status"]) == (source, "available"), (
        f"after the refusal the automated snapshot reads {still['EngineVersion']!r} "
        f"{still['Status']!r}, expected {source!r} 'available'"
    )

    accepted = rds.modify_db_snapshot(DBSnapshotIdentifier=manual, EngineVersion=target)
    assert accepted["DBSnapshot"]["DBSnapshotIdentifier"] == manual, (
        f"the manual upgrade answered for {accepted['DBSnapshot'].get('DBSnapshotIdentifier')!r}"
    )
    done = _wait(ctx, lambda: _snapshot(rds, manual),
                 lambda s: s["Status"] == "available" and s["EngineVersion"] == target,
                 f"snapshot {manual} available at {target}")
    assert done["SnapshotType"] == "manual", f"snapshot type became {done['SnapshotType']!r}"
    again = _snapshot(rds, auto_id)
    assert again["EngineVersion"] == source, (
        f"upgrading the manual snapshot moved the automated one to {again['EngineVersion']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
