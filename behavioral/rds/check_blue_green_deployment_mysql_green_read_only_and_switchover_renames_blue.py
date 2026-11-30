"""blue-green-deployment-mysql-green-read-only-and-switchover-renames-blue."""

from __future__ import annotations

import secrets
import string
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "blue-green-deployment-mysql-green-read-only-and-switchover-renames-blue"
GROUP = "blue-green-deployment"
SERVICES = ["rds"]

_DB = "bgtruth"
_ADMIN = "sim2real"
_PORT = 3306
_TAGS = [
    {"Key": "sim2real:managed", "Value": "true"},
    {"Key": "sim2real:prefix", "Value": "sim2real-behav"},
    {"Key": "sim2real", "Value": "blue-green-deployment-mysql-green-read-only"},
]
#: ER_OPTION_PREVENTS_STATEMENT -- "The MySQL server is running with the --read-only option so it
#: cannot execute this statement".
_ER_OPTION_PREVENTS_STATEMENT = 1290
_READ_ONLY_REFUSAL = (
    "The MySQL server is running with the --read-only option so it cannot execute this statement"
)

_BUSY_CODES = (
    "DependencyViolation", "InvalidDBInstanceState", "InvalidDBSubnetGroupStateFault",
    "InvalidDBParameterGroupState", "OperationAbortedException",
)


def _poll_until(probe, pred, *, timeout_s, interval_s, description):
    deadline = time.monotonic() + timeout_s
    while True:
        last = probe()
        if pred(last):
            return last
        if time.monotonic() >= deadline:
            raise AssertionError(f"{description} not observed within {timeout_s}s; last {last!r}")
        time.sleep(interval_s)


def _retry_delete(fn, *tolerated_codes, timeout_s=900, interval_s=2, what=""):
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
    """A fresh random admin password per run. Letters and digits only: RDS rejects / @ \" and
    space."""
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
        Description="sim2real RDS blue/green data plane", VpcId=net.vpc_id,
        TagSpecifications=[{"ResourceType": "security-group", "Tags": _TAGS}],
    )["GroupId"]
    ctx.on_cleanup(lambda: _retry_delete(
        lambda: ec2.delete_security_group(GroupId=sg_id), "InvalidGroup.NotFound",
        what=f"security group {sg_id}"))
    ec2.authorize_security_group_ingress(GroupId=sg_id, IpPermissions=[ctx.private_ingress(_PORT)])

    group_name = ctx.unique_name("sim2real-behav-subnets-")
    rds.create_db_subnet_group(
        DBSubnetGroupName=group_name, DBSubnetGroupDescription="sim2real blue/green subnets",
        SubnetIds=net.private_subnet_ids, Tags=_TAGS,
    )
    ctx.on_cleanup(lambda: _retry_delete(
        lambda: rds.delete_db_subnet_group(DBSubnetGroupName=group_name),
        "DBSubnetGroupNotFoundFault", what=f"db subnet group {group_name}"))
    return group_name, sg_id


def _instance_or_none(rds, inst_id):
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
        "DBInstanceNotFound", timeout_s=1800, what=f"db instance {inst_id}")
    _poll_until(lambda: _instance_or_none(rds, inst_id), lambda i: i is None, timeout_s=1800,
                interval_s=2, description=f"db instance {inst_id} disappearing")


def _bg_or_none(rds, bg_id):
    try:
        return rds.describe_blue_green_deployments(
            BlueGreenDeploymentIdentifier=bg_id)["BlueGreenDeployments"][0]
    except ClientError as exc:
        if exc.response.get("Error", {}).get("Code") == "BlueGreenDeploymentNotFoundFault":
            return None
        raise


def _teardown_bg(rds, bg_id, old_name, timeout_s=1800):
    """Delete the BlueGreenDeployment tracking object -- with ``DeleteTarget`` only while it has
    not switched over, since the API refuses that option once it has -- then the renamed demoted
    ("-old1") instance if switchover ever ran; raise naming whatever is still present at the
    deadline."""
    deadline = time.monotonic() + timeout_s
    bg = _bg_or_none(rds, bg_id)
    if bg is not None:
        try:
            rds.delete_blue_green_deployment(
                BlueGreenDeploymentIdentifier=bg_id,
                **({} if bg["Status"] == "SWITCHOVER_COMPLETED" else {"DeleteTarget": True}),
            )
        except ClientError as exc:
            if exc.response.get("Error", {}).get("Code") != "BlueGreenDeploymentNotFoundFault":
                raise
        while time.monotonic() < deadline and _bg_or_none(rds, bg_id) is not None:
            time.sleep(2)
        if _bg_or_none(rds, bg_id) is not None:
            raise RuntimeError(f"blue/green deployment {bg_id} still present {timeout_s}s into teardown")
    if _instance_or_none(rds, old_name) is not None:
        _delete_instance(rds, old_name)


def _default_engine_version(rds, engine):
    versions = rds.describe_db_engine_versions(Engine=engine, DefaultOnly=True).get(
        "DBEngineVersions", [])
    assert versions, f"no default {engine!r} engine version is orderable in {rds.meta.region_name}"
    return versions[0]["EngineVersion"]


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
                           database=_DB, connect_timeout=30, autocommit=True)


def _sql_rows(conn, statement, params=None):
    with conn.cursor() as cur:
        cur.execute(statement, params)
        if cur.description is None:
            return []
        return [tuple(r) for r in cur.fetchall()]


def _rows_on(host, port, password, statement, params=None):
    """A fresh connection per read, so a read can never be served from a stale session."""
    conn = _my_connect(host, port, password)
    try:
        return _sql_rows(conn, statement, params)
    finally:
        conn.close()


def _green_instance_id(bg, source_arn):
    """The DB instance identifier RDS assigned the green side, parsed from its ARN."""
    for member in bg["SwitchoverDetails"]:
        if member["SourceMember"] == source_arn:
            return member["TargetMember"].rsplit(":", 1)[-1]
    raise AssertionError(f"no switchover member sources {source_arn!r}: {bg['SwitchoverDetails']!r}")



def _mysql_refusal(pymysql, fn):
    """The (errno, message) of the MySQL error fn() raises; raises AssertionError if it succeeds."""
    try:
        fn()
    except pymysql.MySQLError as exc:
        return exc.args[0], str(exc.args[1]) if len(exc.args) > 1 else ""
    raise AssertionError("the statement must be refused, but it was accepted")


@tags("axis:rejection", "cap:c2", "cap:c4", "concern:data-plane", "concern:negative-classes",
      "dp:native", "net:private", "plane:control", "plane:data")
def run(ctx) -> None:
    """Before switchover, a Blue/Green green MySQL instance carries blue's writes, reports
    @@read_only=1, and refuses a write with MySQL errno 1290 naming --read-only. Switchover moves
    the blue name and endpoint onto it with every row; blue is kept, renamed "-old1".

    Reference: https://docs.aws.amazon.com/AmazonRDS/latest/UserGuide/blue-green-deployments-switching.html
    """
    rds = ctx.client("rds")
    engine = "mysql"
    version = _default_engine_version(rds, engine)
    klass = _orderable_class(rds, engine, version)
    password = _password()
    subnet_group, sg_id = _network(ctx)

    src_id = ctx.unique_name("sim2real-behav-bgsrc-")
    rds.create_db_instance(
        DBInstanceIdentifier=src_id, Engine=engine, EngineVersion=version,
        DBInstanceClass=klass, AllocatedStorage=20, StorageType="gp3", MasterUsername=_ADMIN,
        MasterUserPassword=password, DBName=_DB, DBSubnetGroupName=subnet_group,
        VpcSecurityGroupIds=[sg_id],
        # A Blue/Green deployment on RDS for MySQL requires automated backups (they are what
        # turns binary logging on), so BackupRetentionPeriod cannot be 0 here.
        BackupRetentionPeriod=1, MultiAZ=False, PubliclyAccessible=False,
        DeletionProtection=False, Tags=_TAGS,
    )
    ctx.on_cleanup(lambda: _delete_instance(rds, src_id))
    src = _poll_until(
        lambda: _instance_or_none(rds, src_id),
        lambda i: i is not None and i.get("DBInstanceStatus") == "available",
        timeout_s=1500, interval_s=2, description=f"source {src_id} reaching 'available'")
    src_arn = src["DBInstanceArn"]
    src_host, src_port = src["Endpoint"]["Address"], src["Endpoint"]["Port"]
    src_host_dial, src_port_dial = ctx.endpoint_host(src_host, int(src_port))

    table = "t_" + ctx.unique_name("r").replace("-", "_")[-20:]
    conn = _my_connect(src_host_dial, src_port_dial, password)
    try:
        _sql_rows(conn, f"CREATE TABLE {table} (id INT PRIMARY KEY, note VARCHAR(64))")
        _sql_rows(conn, f"INSERT INTO {table} VALUES (1, 'before-switchover')")
        seeded = _sql_rows(conn, f"SELECT id, note FROM {table} ORDER BY id")
        assert seeded == [(1, "before-switchover")], f"the source must hold its write; got {seeded!r}"
    finally:
        conn.close()

    bg_name = ctx.unique_name("sim2real-behav-bg-")
    resp = rds.create_blue_green_deployment(
        BlueGreenDeploymentName=bg_name, Source=src_arn, Tags=_TAGS,
    )
    bg_id = resp["BlueGreenDeployment"]["BlueGreenDeploymentIdentifier"]
    old_name = f"{src_id}-old1"
    ctx.on_cleanup(lambda: _teardown_bg(rds, bg_id, old_name))

    bg = _poll_until(
        lambda: _bg_or_none(rds, bg_id), lambda b: b is not None and b["Status"] == "AVAILABLE",
        timeout_s=1800, interval_s=2, description=f"blue/green deployment {bg_id} reaching AVAILABLE")
    green_id = _green_instance_id(bg, src_arn)
    # The deployment can report AVAILABLE a little before DescribeDBInstances does for the green
    # side; switchover refuses while the green instance itself is not yet "available".
    green = _poll_until(
        lambda: _instance_or_none(rds, green_id),
        lambda i: i is not None and i.get("DBInstanceStatus") == "available",
        timeout_s=900, interval_s=2, description=f"green instance {green_id} reaching 'available'")
    green_host, green_port = green["Endpoint"]["Address"], green["Endpoint"]["Port"]
    green_host_dial, green_port_dial = ctx.endpoint_host(green_host, int(green_port))

    # --- 1. the blue write reaches the green environment, polled.
    select = f"SELECT id, note FROM {table} ORDER BY id"
    seen = _poll_until(lambda: _rows_on(green_host_dial, green_port_dial, password, select),
                       lambda r: r == [(1, "before-switchover")], timeout_s=1200, interval_s=2,
                       description="the blue write becoming readable on green")
    assert seen == [(1, "before-switchover")], f"green rows {seen!r}"
    green_ro = _rows_on(green_host_dial, green_port_dial, password, "SELECT @@global.read_only")
    assert green_ro == [(1,)], f"green must report @@read_only 1 before switchover; got {green_ro!r}"

    # --- 2. negative: a write on green before switchover.
    import pymysql

    gconn = _my_connect(green_host_dial, green_port_dial, password)
    try:
        refusal = _mysql_refusal(
            pymysql, lambda: _sql_rows(gconn, f"INSERT INTO {table} VALUES (2, 'written-on-green')"))
        assert refusal == (_ER_OPTION_PREVENTS_STATEMENT, _READ_ONLY_REFUSAL), (
            f"the green instance must refuse the write with "
            f"{(_ER_OPTION_PREVENTS_STATEMENT, _READ_ONLY_REFUSAL)!r}; got {refusal!r}")
        green_rows = _sql_rows(gconn, select)
        assert green_rows == [(1, "before-switchover")], (
            f"the refused INSERT must leave green unchanged; got {green_rows!r}")
    finally:
        gconn.close()
    blue_rows = _rows_on(src_host_dial, src_port_dial, password, select)
    assert blue_rows == [(1, "before-switchover")], (
        f"a write refused on green must not appear on blue; got {blue_rows!r}")

    # --- 3. switchover: the blue identifier and endpoint move onto the (former) green instance.
    bg = None
    for _attempt in range(2):
        rds.switchover_blue_green_deployment(BlueGreenDeploymentIdentifier=bg_id, SwitchoverTimeout=600)
        bg = _poll_until(
            lambda: _bg_or_none(rds, bg_id),
            lambda b: b is not None and b["Status"] in ("SWITCHOVER_COMPLETED", "SWITCHOVER_FAILED", "AVAILABLE"),
            timeout_s=1200, interval_s=2, description=f"blue/green deployment {bg_id} finishing switchover")
        if bg["Status"] == "AVAILABLE":
            bg = _poll_until(
                lambda: _bg_or_none(rds, bg_id),
                lambda b: b is not None and b["Status"] in ("SWITCHOVER_COMPLETED", "SWITCHOVER_FAILED"),
                timeout_s=600, interval_s=2, description=f"blue/green deployment {bg_id} settling")
        if bg["Status"] == "SWITCHOVER_COMPLETED":
            break
    assert bg["Status"] == "SWITCHOVER_COMPLETED", (
        f"expected blue/green deployment {bg_id!r} to reach SWITCHOVER_COMPLETED, got {bg['Status']!r}")

    promoted = rds.describe_db_instances(DBInstanceIdentifier=src_id)["DBInstances"][0]
    assert promoted["Endpoint"]["Address"] == src_host, (
        f"after switchover the original name {src_id!r} must keep serving {src_host!r}; "
        f"got {promoted['Endpoint']['Address']!r}")
    promoted_host_dial, promoted_port_dial = ctx.endpoint_host(
        promoted["Endpoint"]["Address"], int(promoted["Endpoint"]["Port"]))
    promoted_rows = _rows_on(promoted_host_dial, promoted_port_dial, password, select)
    assert promoted_rows == [(1, "before-switchover")], (
        f"the promoted instance under the original name must hold every row; got {promoted_rows!r}")

    assert promoted["DbiResourceId"] == green["DbiResourceId"], (
        f"the original name {src_id!r} must now resolve to the former green instance "
        f"{green['DbiResourceId']!r}; it resolves to {promoted['DbiResourceId']!r}")
    demoted = rds.describe_db_instances(DBInstanceIdentifier=old_name)["DBInstances"][0]
    assert demoted["DbiResourceId"] == src["DbiResourceId"], (
        f"{old_name!r} must be the former blue instance {src['DbiResourceId']!r}; it is "
        f"{demoted['DbiResourceId']!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
