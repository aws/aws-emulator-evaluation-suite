"""mysql-autocommit-off-uncommitted-update-lock-wait-rejected-until-rollback."""
from __future__ import annotations

import secrets
import time

import pymysql
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "mysql-autocommit-off-uncommitted-update-lock-wait-rejected-until-rollback"
GROUP = "transactions"
SERVICES = ["rds"]

_PORT = 3306
_SCHEMA = "stock"
_SETTLING = ("creating", "backing-up", "modifying", "configuring-enhanced-monitoring",
             "configuring-log-exports")
_LOCK_WAIT = (1205, "Lock wait timeout exceeded; try restarting transaction")


def _poll(read, done, budget_s, what):
    """Read until ``done`` holds, starting at 2 s between reads and backing off; raise on timeout."""
    deadline = time.monotonic() + budget_s
    pause = 2.0
    while True:
        seen = read()
        if done(seen):
            return seen
        if time.monotonic() + pause > deadline:
            raise AssertionError(f"{what}; last read {seen!r} after {budget_s:.0f}s")
        time.sleep(pause)
        pause = min(pause * 1.5, 20.0)


def _describe(rds, ident):
    try:
        return rds.describe_db_instances(DBInstanceIdentifier=ident)["DBInstances"][0]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "DBInstanceNotFound":
            return None
        raise


def _left(ctx, floor_s):
    remaining = ctx.time_left()
    return max(floor_s, (remaining if remaining is not None else 1500.0) - 60.0)


def _delete_instance(ctx, rds, ident, held):
    """Let a create finish, delete without a snapshot, then poll until it reads not found."""
    now = _poll(lambda: _describe(rds, ident),
                lambda i: i is None or i["DBInstanceStatus"] not in _SETTLING,
                _left(ctx, 120), f"instance {ident} stayed in a settling state")
    if now is not None and now["DBInstanceStatus"] != "deleting":
        try:
            rds.delete_db_instance(DBInstanceIdentifier=ident, SkipFinalSnapshot=True,
                                   DeleteAutomatedBackups=True)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "DBInstanceNotFound":
                raise
    _poll(lambda: _describe(rds, ident), lambda i: i is None, _left(ctx, 120),
          f"instance {ident} was still listed after its delete")
    held.discard(ident)


def _delete_subnet_group(rds, name, held):
    if held:
        raise AssertionError(f"subnet group {name} left in place: {sorted(held)} not confirmed deleted")
    try:
        rds.delete_db_subnet_group(DBSubnetGroupName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "DBSubnetGroupNotFoundFault":
            raise


def _delete_group(ec2, group_id, held):
    """Remove the security group after the instance; a released interface can hold it a moment."""
    if held:
        raise AssertionError(f"security group {group_id} left in place: {sorted(held)} still exists")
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


def _connect(host, port, user, password):
    return pymysql.connect(host=host, port=port, user=user, password=password, database=_SCHEMA,
                           connect_timeout=20, read_timeout=60, write_timeout=60, autocommit=True)


def _scalar(conn, sql):
    with conn.cursor() as cur:
        cur.execute(sql)
        return cur.fetchone()[0]


def _mysql_error(conn, sql):
    """The (errno, message) ``sql`` fails with; a statement that succeeds raises."""
    try:
        with conn.cursor() as cur:
            affected = cur.execute(sql)
    except pymysql.err.MySQLError as exc:
        return exc.args[0], exc.args[1]
    raise AssertionError(f"expected {sql!r} to be refused, but it changed {affected!r} rows")


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:native",
      "net:private", "plane:data")
def run(ctx) -> None:
    """Under autocommit=0 an UPDATE without START TRANSACTION holds its row lock, so another
    session's UPDATE of that row fails with lock wait timeout 1205 until ROLLBACK releases it.
    """
    rds = ctx.client("rds")
    ec2 = ctx.client("ec2")
    net = ctx.network()
    labels = [{"Key": "sim2real", "Value": CHECK}]
    held: set = set()

    group_id = ec2.create_security_group(
        GroupName=ctx.unique_name("sim2real-behav-mylock-sg-"),
        Description="mysql port for the runner group", VpcId=net.vpc_id,
        TagSpecifications=[{"ResourceType": "security-group", "Tags": labels}],
    )["GroupId"]
    ctx.on_cleanup(lambda g=group_id: _delete_group(ec2, g, held))
    assert group_id.startswith("sg-"), f"CreateSecurityGroup answered {group_id!r}"
    ec2.authorize_security_group_ingress(GroupId=group_id, IpPermissions=[ctx.private_ingress(_PORT)])

    subnets = ctx.unique_name("sim2real-behav-mylock-sng-")
    rds.create_db_subnet_group(
        DBSubnetGroupName=subnets, DBSubnetGroupDescription="private tier for a lock check",
        SubnetIds=net.private_subnet_ids, Tags=labels,
    )
    ctx.on_cleanup(lambda n=subnets: _delete_subnet_group(rds, n, held))

    ident = ctx.unique_name("sim2real-behav-mylock-")
    db_user = "stockuser"
    db_password = secrets.token_hex(16)
    held.add(ident)
    made = rds.create_db_instance(
        DBInstanceIdentifier=ident, Engine="mysql", DBInstanceClass="db.t4g.micro",
        AllocatedStorage=20, StorageType="gp2", MasterUsername=db_user,
        MasterUserPassword=db_password, DBName=_SCHEMA, VpcSecurityGroupIds=[group_id],
        DBSubnetGroupName=subnets, PubliclyAccessible=False, MultiAZ=False,
        BackupRetentionPeriod=0, StorageEncrypted=False, DeletionProtection=False, Tags=labels,
    )["DBInstance"]
    ctx.on_cleanup(lambda i=ident: _delete_instance(ctx, rds, i, held))
    assert made["DbiResourceId"].startswith("db-"), f"DbiResourceId was {made['DbiResourceId']!r}"

    up = _poll(lambda: _describe(rds, ident),
               lambda i: i is not None and i["DBInstanceStatus"] == "available",
               _left(ctx, 600), f"instance {ident} did not reach available")
    host, port = ctx.endpoint_host(up["Endpoint"]["Address"], int(up["Endpoint"]["Port"]))

    holder = _connect(host, port, db_user, db_password)
    ctx.on_cleanup(holder.close)
    with holder.cursor() as cur:
        cur.execute("CREATE TABLE bin (id INT PRIMARY KEY, qty INT NOT NULL) ENGINE=InnoDB")
        cur.execute("INSERT INTO bin VALUES (1, 10)")
    contender = _connect(host, port, db_user, db_password)
    ctx.on_cleanup(contender.close)
    with contender.cursor() as cur:
        cur.execute("SET SESSION innodb_lock_wait_timeout = 1")

    with contender.cursor() as cur:
        moved = cur.execute("UPDATE bin SET qty = 11 WHERE id = 1")
    assert moved == 1, f"the unlocked control UPDATE changed {moved!r} rows, expected 1"
    assert _scalar(holder, "SELECT qty FROM bin WHERE id = 1") == 11, "the control UPDATE was not stored"

    with holder.cursor() as cur:
        cur.execute("SET autocommit=0")
    assert int(_scalar(holder, "SELECT @@autocommit")) == 0, "SET autocommit=0 did not take effect"
    with holder.cursor() as cur:
        locked = cur.execute("UPDATE bin SET qty = 20 WHERE id = 1")
    assert locked == 1, f"the UPDATE under autocommit=0 changed {locked!r} rows, expected 1"

    refused = _mysql_error(contender, "UPDATE bin SET qty = 30 WHERE id = 1")
    assert refused == _LOCK_WAIT, f"the competing UPDATE failed with {refused!r}, expected {_LOCK_WAIT!r}"
    seen = _scalar(contender, "SELECT qty FROM bin WHERE id = 1")
    assert seen == 11, f"after the refused UPDATE another session read qty {seen!r}, expected 11"

    with holder.cursor() as cur:
        cur.execute("ROLLBACK")
    with contender.cursor() as cur:
        retried = cur.execute("UPDATE bin SET qty = 30 WHERE id = 1")
    assert retried == 1, f"after ROLLBACK the same UPDATE changed {retried!r} rows, expected 1"
    final = _scalar(holder, "SELECT qty FROM bin WHERE id = 1")
    assert final == 30, f"after ROLLBACK and the retried UPDATE the holder read qty {final!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
