"""mariadb-duplicate-primary-key-and-utf8mb4-round-trip."""

from __future__ import annotations

import secrets
import string
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "mariadb-duplicate-primary-key-and-utf8mb4-round-trip"
GROUP = "engine-truth"
SERVICES = ["rds"]

_DB = "enginetruth"
_ADMIN = "sim2real"
_PORT = 3306
_ENGINE = "mariadb"
_TAGS = [
    {"Key": "sim2real:managed", "Value": "true"},
    {"Key": "sim2real:prefix", "Value": "sim2real-behav"},
    {"Key": "sim2real", "Value": "mariadb-duplicate-primary-key-and-utf8mb4-round-trip"},
]
_EMOJI = "\U0001F600"  # GRINNING FACE, outside the BMP: 4 bytes in UTF-8 (F0 9F 98 80)


def _poll_until(probe, pred, *, timeout_s, interval_s, description):
    """Poll probe() until pred(value); RAISE on the deadline, never return the last value."""
    deadline = time.monotonic() + timeout_s
    while True:
        last = probe()
        if pred(last):
            return last
        if time.monotonic() >= deadline:
            raise AssertionError(
                f"{description} was not observed within {timeout_s}s; last saw {last!r}"
            )
        time.sleep(interval_s)


_BUSY_CODES = (
    "DependencyViolation", "InvalidDBInstanceState", "InvalidDBSubnetGroupStateFault",
    "InvalidDBParameterGroupState",
)


def _retry_delete(fn, *tolerated_codes, timeout_s=900, interval_s=2, what=""):
    """Delete; the tolerated not-found codes count as deleted, a refusal while a dependency is
    still being released is retried to the deadline, and every other error raises."""
    deadline = time.monotonic() + timeout_s
    while True:
        try:
            fn()
            return
        except ClientError as exc:
            code = exc.response.get("Error", {}).get("Code")
            if code in tolerated_codes:
                return
            if code not in _BUSY_CODES or time.monotonic() >= deadline:
                raise RuntimeError(f"{what or fn!r} not deleted: {code!r}") from exc
        time.sleep(interval_s)


def _password():
    """A fresh random admin password per run, so it is never a constant. Letters and digits
    only: RDS rejects / @ " and space."""
    alphabet = string.ascii_letters + string.digits
    return "S2r" + "".join(secrets.choice(alphabet) for _ in range(29))


def _network(ctx):
    """A security group admitting only the in-VPC runner on the DB port and a DB subnet group over
    the run's shared network's private subnets; the check never modifies the network."""
    ec2 = ctx.client("ec2")
    rds = ctx.client("rds")
    net = ctx.network()
    sg_id = ec2.create_security_group(
        GroupName=ctx.unique_name("sim2real-behav-sg-"),
        Description="sim2real RDS engine-truth data plane", VpcId=net.vpc_id,
        TagSpecifications=[{"ResourceType": "security-group", "Tags": _TAGS}],
    )["GroupId"]
    ctx.on_cleanup(lambda: _retry_delete(
        lambda: ec2.delete_security_group(GroupId=sg_id), "InvalidGroup.NotFound",
        what=f"security group {sg_id}"))
    ec2.authorize_security_group_ingress(GroupId=sg_id, IpPermissions=[ctx.private_ingress(_PORT)])

    group_name = ctx.unique_name("sim2real-behav-subnets-")
    rds.create_db_subnet_group(
        DBSubnetGroupName=group_name, DBSubnetGroupDescription="sim2real engine-truth subnets",
        SubnetIds=net.private_subnet_ids, Tags=_TAGS,
    )
    ctx.on_cleanup(lambda: _retry_delete(
        lambda: rds.delete_db_subnet_group(DBSubnetGroupName=group_name),
        "DBSubnetGroupNotFoundFault", what=f"db subnet group {group_name}"))
    return group_name, sg_id


def _instance(rds, inst_id):
    try:
        found = rds.describe_db_instances(DBInstanceIdentifier=inst_id)["DBInstances"]
        return found[0] if found else None
    except ClientError as exc:
        if exc.response.get("Error", {}).get("Code") == "DBInstanceNotFound":
            return None
        raise


def _delete_instance(rds, inst_id):
    _retry_delete(
        lambda: rds.delete_db_instance(
            DBInstanceIdentifier=inst_id, SkipFinalSnapshot=True, DeleteAutomatedBackups=True),
        "DBInstanceNotFound", what=f"db instance {inst_id}")
    try:
        _poll_until(lambda: _instance(rds, inst_id), lambda i: i is None, timeout_s=1500,
                    interval_s=2, description=f"db instance {inst_id} disappearing")
    except AssertionError as exc:
        raise RuntimeError(f"{exc}") from exc


def _default_engine_version(rds, engine):
    versions = rds.describe_db_engine_versions(Engine=engine, DefaultOnly=True).get(
        "DBEngineVersions", [])
    assert versions, f"no default {engine!r} engine version is orderable in {rds.meta.region_name}"
    return versions[0]


def _orderable_class(rds, engine, version):
    classes = set()
    for page in rds.get_paginator("describe_orderable_db_instance_options").paginate(
            Engine=engine, EngineVersion=version):
        for opt in page.get("OrderableDBInstanceOptions", []):
            classes.add(opt["DBInstanceClass"])
    for want in ("db.t4g.micro", "db.t3.micro", "db.t4g.small", "db.t3.small"):
        if want in classes:
            return want
    raise AssertionError(f"no small orderable class for {engine} {version}: {sorted(classes)!r}")


def _my_connect(host, port, password):
    import pymysql

    return pymysql.connect(host=host, port=int(port), user=_ADMIN, password=password,
                           database=_DB, charset="utf8mb4", connect_timeout=30,
                           autocommit=True)


def _my_connect_retry(host, port, password, *, budget_s=300):
    import pymysql

    deadline = time.monotonic() + budget_s
    while True:
        try:
            return _my_connect(host, port, password)
        except pymysql.err.OperationalError as exc:
            if time.monotonic() >= deadline:
                raise AssertionError(
                    f"could not open a mysql connection to {host}:{port} within {budget_s}s: "
                    f"{exc!r}") from exc
        time.sleep(2)


def _rows(conn, statement, params=None):
    with conn.cursor() as cur:
        cur.execute(statement, params)
        if cur.description is None:
            return []
        return [tuple(r) for r in cur.fetchall()]


def _exec(conn, statement, params=None):
    """-> affected row count."""
    with conn.cursor() as cur:
        return cur.execute(statement, params)


def _refusal(conn, statement, params=None):
    """Run a statement that MUST be refused -> (errno, message).

    Raises when the engine ACCEPTS it, rather than returning a sentinel: an accepted write is the
    strongest possible signal, and it must not read like a mere error-number mismatch."""
    import pymysql

    try:
        with conn.cursor() as cur:
            cur.execute(statement, params)
    except pymysql.err.MySQLError as exc:
        return exc.args[0], exc.args[1] if len(exc.args) > 1 else None
    raise AssertionError(f"the engine ACCEPTED a statement it must refuse: {statement!r} {params!r}")


def _duplicate_key_beat(conn):
    _exec(conn, "CREATE TABLE s2r_accounts (id INT PRIMARY KEY, label VARCHAR(32) NOT NULL) "
                "ENGINE=InnoDB")
    # positive control: two distinct primary keys are both admitted
    for row_id, label in ((1, "ada"), (2, "bob")):
        landed = _exec(conn, "INSERT INTO s2r_accounts (id, label) VALUES (%s, %s)",
                       (row_id, label))
        assert landed == 1, f"control insert of {row_id!r} must land; affected {landed!r}"
    # negative: the colliding primary key
    refused = _refusal(conn, "INSERT INTO s2r_accounts (id, label) VALUES (%s, %s)", (1, "eve"))
    assert refused == (1062, "Duplicate entry '1' for key 'PRIMARY'"), (
        f"a duplicate PRIMARY KEY must be refused with MariaDB error 1062 naming 'PRIMARY'; "
        f"got {refused!r}")
    # effect absent: the colliding row never overwrote the original
    left = _rows(conn, "SELECT id, label FROM s2r_accounts ORDER BY id")
    assert left == [(1, "ada"), (2, "bob")], (
        f"the refused duplicate must leave the original rows untouched; table holds {left!r}")


def _utf8mb4_round_trip_beat(conn):
    _exec(conn, "CREATE TABLE s2r_notes (id INT PRIMARY KEY, body VARCHAR(16) "
                "CHARACTER SET utf8mb4 NOT NULL) ENGINE=InnoDB")
    charset = _rows(conn, "SELECT CHARACTER_SET_NAME FROM information_schema.COLUMNS "
                          "WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME = 's2r_notes' "
                          "AND COLUMN_NAME = 'body'")
    assert charset == [("utf8mb4",)], f"the column must carry charset utf8mb4; got {charset!r}"
    landed = _exec(conn, "INSERT INTO s2r_notes (id, body) VALUES (1, %s)", (_EMOJI,))
    assert landed == 1, f"the utf8mb4 column must admit the 4-byte emoji; affected {landed!r}"
    stored = _rows(conn, "SELECT body, HEX(body), CHAR_LENGTH(body), LENGTH(body) "
                        "FROM s2r_notes WHERE id = 1")
    assert stored == [(_EMOJI, "F09F9880", 1, 4)], (
        f"the utf8mb4 column must round-trip the 4-byte emoji as one character F09F9880 "
        f"byte-exact; got {stored!r}")


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:native",
      "net:private", "plane:data")
def run(ctx) -> None:
    """RDS MariaDB's InnoDB refuses a duplicate PRIMARY KEY with error 1062 naming 'PRIMARY'
    beside a positive control that distinct keys land, and a utf8mb4 column round-trips a
    4-byte character byte-exact."""
    rds = ctx.client("rds")
    ver = _default_engine_version(rds, _ENGINE)
    version = ver["EngineVersion"]
    klass = _orderable_class(rds, _ENGINE, version)
    password = _password()
    try:
        subnet_group, sg_id = _network(ctx)

        inst_id = ctx.unique_name("sim2real-behav-mdb-")
        rds.create_db_instance(
            DBInstanceIdentifier=inst_id, Engine=_ENGINE, EngineVersion=version,
            DBInstanceClass=klass, AllocatedStorage=20, MasterUsername=_ADMIN,
            MasterUserPassword=password, DBName=_DB, DBSubnetGroupName=subnet_group,
            VpcSecurityGroupIds=[sg_id], BackupRetentionPeriod=0, PubliclyAccessible=False,
            DeletionProtection=False, Tags=_TAGS,
        )
        ctx.on_cleanup(lambda: _delete_instance(rds, inst_id))

        inst = _poll_until(lambda: _instance(rds, inst_id),
                           lambda i: i is not None and i.get("DBInstanceStatus") == "available",
                           timeout_s=1800, interval_s=2,
                           description=f"db instance {inst_id} reaching 'available'")
        host, port = inst["Endpoint"]["Address"], inst["Endpoint"]["Port"]
        host_dial, port_dial = ctx.endpoint_host(host, int(port))

        conn = _my_connect_retry(host_dial, port_dial, password)
        try:
            _duplicate_key_beat(conn)
            _utf8mb4_round_trip_beat(conn)
        finally:
            conn.close()
    finally:
        ctx.run_cleanups()


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
