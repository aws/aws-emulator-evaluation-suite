"""modify-instance-nonexistent-parameter-or-option-group-rejected."""
from __future__ import annotations

import secrets
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "modify-instance-nonexistent-parameter-or-option-group-rejected"
GROUP = "errors"
SERVICES = ['rds']


# ===== helpers (self-contained) =====
_TAGS = [
    {"Key": "sim2real:managed", "Value": "true"},
    {"Key": "sim2real:prefix", "Value": "sim2real-behav"},
]
_USER = "sim2real"
_PASS = "S2r" + secrets.token_urlsafe(18)


def _poll(fn, pred, *, timeout_s, interval_s=5):
    """Poll fn() until pred(value) or the deadline; returns the last value seen."""
    deadline = time.monotonic() + timeout_s
    val = fn()
    while not pred(val):
        if time.monotonic() >= deadline:
            return val
        time.sleep(interval_s)
        val = fn()
    return val


def _error(fn) -> tuple[str, str]:
    """The (Error.Code, Error.Message) ``fn`` raises. An unexpected success raises too, naming
    what came back."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message")
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _instance(rds, inst_id):
    """DescribeDBInstances for one id, or None when it no longer exists."""
    try:
        return rds.describe_db_instances(DBInstanceIdentifier=inst_id)["DBInstances"][0]
    except ClientError as exc:
        if exc.response.get("Error", {}).get("Code") == "DBInstanceNotFound":
            return None
        raise


def _wait_instance_available(rds, inst_id, *, timeout_s=1500.0):
    """Poll a DB instance to 'available' and return its describe payload."""
    inst = _poll(lambda: _instance(rds, inst_id),
                 lambda i: i is not None and i.get("DBInstanceStatus") == "available",
                 timeout_s=timeout_s, interval_s=2)
    assert inst is not None, f"DB instance {inst_id} vanished while waiting for 'available'"
    assert inst["DBInstanceStatus"] == "available", (
        f"DB instance {inst_id} did not reach 'available' within {timeout_s}s; "
        f"last status {inst['DBInstanceStatus']!r}")
    return inst


def _delete_instance(rds, inst_id):
    """Best-effort teardown: delete an instance with no final snapshot, retrying busy states."""
    deadline = time.monotonic() + 1500.0
    while True:
        try:
            rds.delete_db_instance(DBInstanceIdentifier=inst_id, SkipFinalSnapshot=True,
                                   DeleteAutomatedBackups=True)
            break
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "DBInstanceNotFound":
                return
            if code != "InvalidDBInstanceState" or time.monotonic() >= deadline:
                raise
            if (_instance(rds, inst_id) or {}).get("DBInstanceStatus") in (None, "deleting"):
                break
            time.sleep(2)
    _poll(lambda: _instance(rds, inst_id), lambda i: i is None, timeout_s=1500.0, interval_s=2)


def _delete_when_released(delete, busy_codes, gone_codes, timeout_s=1500.0, interval_s=2):
    """Delete a group, retrying while a resource that is being deleted still uses it."""
    deadline = time.monotonic() + timeout_s
    while True:
        try:
            delete()
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code in gone_codes:
                return
            if code not in busy_codes or time.monotonic() >= deadline:
                raise
            time.sleep(interval_s)


def _network_db_subnet_group(ctx, client) -> str:
    """A DB subnet group over the run's shared network, deleted once nothing uses it."""
    name = ctx.unique_name("sim2real-net-dbsg-")
    client.create_db_subnet_group(
        DBSubnetGroupName=name,
        DBSubnetGroupDescription="sim2real shared network",
        SubnetIds=ctx.network().subnet_ids,
        Tags=[{"Key": "sim2real:managed", "Value": "true"}],
    )
    ctx.on_cleanup(
        lambda: _delete_when_released(
            lambda: client.delete_db_subnet_group(DBSubnetGroupName=name),
            ("InvalidDBSubnetGroupStateFault", "InvalidDBSubnetGroupState"),
            ("DBSubnetGroupNotFoundFault",),
        )
    )
    return name
# ===== end helpers =====


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """ModifyDBInstance naming a DB parameter group or option group that does not exist is refused
    with DBParameterGroupNotFound / OptionGroupNotFoundFault and the instance keeps its groups.
    """
    rds = ctx.client("rds")
    inst_id = ctx.unique_name("sim2real-behav-inst-")
    rds.create_db_instance(
        DBInstanceIdentifier=inst_id, Engine="mysql", DBInstanceClass="db.t3.micro",
        AllocatedStorage=20, MasterUsername=_USER, MasterUserPassword=_PASS,
        BackupRetentionPeriod=0, DeletionProtection=False, Tags=_TAGS,
        DBSubnetGroupName=_network_db_subnet_group(ctx, rds),
        PubliclyAccessible=False,
    )
    ctx.on_cleanup(lambda: _delete_instance(rds, inst_id))
    before = _wait_instance_available(rds, inst_id)
    missing_pg = ctx.unique_name("sim2real-behav-nopg-")
    missing_og = ctx.unique_name("sim2real-behav-noog-")
    pg_err = ("DBParameterGroupNotFound", f"DBParameterGroup not found: {missing_pg}")
    got = _error(lambda: rds.modify_db_instance(
        DBInstanceIdentifier=inst_id, DBParameterGroupName=missing_pg, ApplyImmediately=True))
    assert got == pg_err, f"a missing parameter group was refused with {got!r}, expected {pg_err!r}"
    og_err = ("OptionGroupNotFoundFault", f"Specified OptionGroupName: {missing_og} not found.")
    got = _error(lambda: rds.modify_db_instance(
        DBInstanceIdentifier=inst_id, OptionGroupName=missing_og, ApplyImmediately=True))
    assert got == og_err, f"a missing option group was refused with {got!r}, expected {og_err!r}"
    after = _instance(rds, inst_id)
    assert [g["DBParameterGroupName"] for g in after["DBParameterGroups"]] == [
        g["DBParameterGroupName"] for g in before["DBParameterGroups"]], (
        f"parameter groups changed to {after['DBParameterGroups']!r}")
    assert [g["OptionGroupName"] for g in after["OptionGroupMemberships"]] == [
        g["OptionGroupName"] for g in before["OptionGroupMemberships"]], (
        f"option groups changed to {after['OptionGroupMemberships']!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
