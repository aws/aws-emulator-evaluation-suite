"""mysql-autocommit-off-update-without-start-transaction-is-undone-by-rollback."""
from __future__ import annotations

import secrets
import time

import pymysql
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "mysql-autocommit-off-update-without-start-transaction-is-undone-by-rollback"
GROUP = "transactions"
SERVICES = ["rds"]

_PORT = 3306
_DB = "ledger"
_UNSETTLED = ("creating", "backing-up", "modifying", "configuring-enhanced-monitoring",
              "configuring-log-exports")


def _wait(read, done, budget_s, what):
    """Poll ``read()`` until ``done(value)``, backing off from 2 s; raise naming ``what`` on timeout."""
    deadline = time.monotonic() + budget_s
    pause = 2.0
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() + pause > deadline:
            raise AssertionError(f"{what}: last read {value!r} after {budget_s:.0f}s")
        time.sleep(pause)
        pause = min(pause * 1.5, 20.0)


def _instance(rds, ident):
    try:
        return rds.describe_db_instances(DBInstanceIdentifier=ident)["DBInstances"][0]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "DBInstanceNotFound":
            return None
        raise


def _budget(ctx, floor_s):
    left = ctx.time_left()
    return max(floor_s, (left if left is not None else 1500.0) - 60.0)


def _remove_instance(ctx, rds, ident, state):
    """Wait out a create, delete with no snapshot, and poll until the instance is not found."""
    current = _wait(lambda: _instance(rds, ident),
                    lambda i: i is None or i["DBInstanceStatus"] not in _UNSETTLED,
                    _budget(ctx, 120), f"instance {ident} never settled before its delete")
    if current is not None and current["DBInstanceStatus"] != "deleting":
        try:
            rds.delete_db_instance(DBInstanceIdentifier=ident, SkipFinalSnapshot=True,
                                   DeleteAutomatedBackups=True)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "DBInstanceNotFound":
                raise
    _wait(lambda: _instance(rds, ident), lambda i: i is None, _budget(ctx, 120),
          f"instance {ident} still present after its delete")
    state["instance_gone"] = True


def _guard_network(state, what):
    if not state["instance_gone"]:
        raise AssertionError(f"{what} kept: the instance {state['instance']} was not confirmed deleted")


def _drop_subnet_group(rds, name, state):
    _guard_network(state, f"subnet group {name}")
    try:
        rds.delete_db_subnet_group(DBSubnetGroupName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "DBSubnetGroupNotFoundFault":
            raise


def _drop_security_group(ec2, group_id, state):
    """Delete the group once the instance is gone; its interface can linger briefly after that."""
    _guard_network(state, f"security group {group_id}")
    pause = 2.0
    for attempt in range(10):
        try:
            ec2.delete_security_group(GroupId=group_id)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "InvalidGroup.NotFound":
                return
            if code != "DependencyViolation" or attempt == 9:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 30.0)


def _session(host, port, user, password):
    return pymysql.connect(host=host, port=port, user=user, password=password, database=_DB,
                           connect_timeout=20, read_timeout=60, write_timeout=60, autocommit=True)


def _one(conn, sql, *args):
    with conn.cursor() as cur:
        cur.execute(sql, args)
        return cur.fetchone()


def _value(conn):
    return _one(conn, "SELECT label FROM item WHERE id = 1")[0]


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:native", "net:private", "plane:data")
def run(ctx) -> None:
    """With autocommit=0 an UPDATE sent without START TRANSACTION stays uncommitted and ROLLBACK
    undoes it for both sessions; with autocommit=1 the same UPDATE commits and survives ROLLBACK.
    """
    rds = ctx.client("rds")
    ec2 = ctx.client("ec2")
    net = ctx.network()
    tag = [{"Key": "sim2real", "Value": CHECK}]
    state = {"instance_gone": True, "instance": None}

    sg_name = ctx.unique_name("sim2real-behav-myac-sg-")
    group_id = ec2.create_security_group(
        GroupName=sg_name, Description="mysql sessions from the runner only", VpcId=net.vpc_id,
        TagSpecifications=[{"ResourceType": "security-group", "Tags": tag}],
    )["GroupId"]
    ctx.on_cleanup(lambda g=group_id: _drop_security_group(ec2, g, state))
    assert group_id.startswith("sg-"), f"CreateSecurityGroup returned GroupId {group_id!r}"
    ec2.authorize_security_group_ingress(GroupId=group_id, IpPermissions=[ctx.private_ingress(_PORT)])

    subnet_group = ctx.unique_name("sim2real-behav-myac-sng-")
    rds.create_db_subnet_group(
        DBSubnetGroupName=subnet_group, DBSubnetGroupDescription="private subnets for one instance",
        SubnetIds=net.private_subnet_ids, Tags=tag,
    )
    ctx.on_cleanup(lambda n=subnet_group: _drop_subnet_group(rds, n, state))

    ident = ctx.unique_name("sim2real-behav-myac-")
    db_user = "appuser"
    db_password = secrets.token_hex(16)
    state.update(instance_gone=False, instance=ident)
    created = rds.create_db_instance(
        DBInstanceIdentifier=ident, Engine="mysql", DBInstanceClass="db.t4g.micro",
        AllocatedStorage=20, StorageType="gp2", MasterUsername=db_user,
        MasterUserPassword=db_password, DBName=_DB, VpcSecurityGroupIds=[group_id],
        DBSubnetGroupName=subnet_group, PubliclyAccessible=False, MultiAZ=False,
        BackupRetentionPeriod=0, StorageEncrypted=False, DeletionProtection=False, Tags=tag,
    )["DBInstance"]
    ctx.on_cleanup(lambda i=ident: _remove_instance(ctx, rds, i, state))
    assert created["DBInstanceIdentifier"] == ident, (
        f"CreateDBInstance answered identifier {created['DBInstanceIdentifier']!r}")
    assert created["DbiResourceId"].startswith("db-"), (
        f"CreateDBInstance answered DbiResourceId {created['DbiResourceId']!r}")

    ready = _wait(lambda: _instance(rds, ident),
                  lambda i: i is not None and i["DBInstanceStatus"] == "available",
                  _budget(ctx, 600), f"instance {ident} did not become available")
    host, port = ctx.endpoint_host(ready["Endpoint"]["Address"], int(ready["Endpoint"]["Port"]))

    setup = _session(host, port, db_user, db_password)
    ctx.on_cleanup(setup.close)
    with setup.cursor() as cur:
        cur.execute("CREATE TABLE item (id INT PRIMARY KEY, label VARCHAR(32) NOT NULL) ENGINE=InnoDB")
        cur.execute("INSERT INTO item VALUES (1, 'original')")

    writer = _session(host, port, db_user, db_password)
    ctx.on_cleanup(writer.close)
    reader = _session(host, port, db_user, db_password)
    ctx.on_cleanup(reader.close)

    with writer.cursor() as cur:
        cur.execute("SET autocommit=0")
    mode = _one(writer, "SELECT @@autocommit")[0]
    assert int(mode) == 0, f"SELECT @@autocommit after SET autocommit=0 returned {mode!r}"
    with writer.cursor() as cur:
        changed = cur.execute("UPDATE item SET label = 'uncommitted' WHERE id = 1")
    assert changed == 1, f"the UPDATE under autocommit=0 matched {changed!r} rows, expected 1"
    own_view = _value(writer)
    assert own_view == "uncommitted", f"the updating session read {own_view!r} before ROLLBACK"
    other_view = _value(reader)
    assert other_view == "original", (
        f"a second session read {other_view!r} while the UPDATE was uncommitted, expected 'original'")

    with writer.cursor() as cur:
        cur.execute("ROLLBACK")
    own_after = _value(writer)
    assert own_after == "original", f"after ROLLBACK the updating session read {own_after!r}"
    other_after = _value(reader)
    assert other_after == "original", f"after ROLLBACK a second session read {other_after!r}"

    with writer.cursor() as cur:
        cur.execute("SET autocommit=1")
    mode = _one(writer, "SELECT @@autocommit")[0]
    assert int(mode) == 1, f"SELECT @@autocommit after SET autocommit=1 returned {mode!r}"
    with writer.cursor() as cur:
        changed = cur.execute("UPDATE item SET label = 'committed' WHERE id = 1")
        cur.execute("ROLLBACK")
    assert changed == 1, f"the UPDATE under autocommit=1 matched {changed!r} rows, expected 1"
    own_kept = _value(writer)
    assert own_kept == "committed", f"under autocommit=1 ROLLBACK left {own_kept!r}, expected 'committed'"
    other_kept = _value(reader)
    assert other_kept == "committed", (
        f"a second session read {other_kept!r} after the autocommitted UPDATE, expected 'committed'")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
