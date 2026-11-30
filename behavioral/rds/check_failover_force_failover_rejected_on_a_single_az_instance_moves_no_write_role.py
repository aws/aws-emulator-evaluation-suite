"""failover-force-failover-rejected-on-a-single-az-instance-moves-no-write-role."""

from __future__ import annotations

import secrets
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "failover-force-failover-rejected-on-a-single-az-instance-moves-no-write-role"
GROUP = "high-availability"
SERVICES = ["rds"]

_DB = "simparitydb"
_USER = "sim2real"
_TABLE = "sim2real_saz_failover"
_ROWS = [(1, "alpha"), (2, "beta")]
_TAGS = [
    {"Key": "sim2real:managed", "Value": "true"},
    {"Key": "sim2real:prefix", "Value": "sim2real-behav"},
    {"Key": "sim2real", "Value": "single-az-force-failover-refused"},
]


# ===== helpers =====
def _password() -> str:
    """A per-run generated admin password, never a checked-in literal."""
    return "S2r" + secrets.token_hex(8)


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


def _error_detail(fn):
    """The AWS error (code, message) raised by fn(); an unexpected success raises instead."""
    try:
        fn()
    except ClientError as exc:
        error = exc.response.get("Error", {})
        return error.get("Code"), error.get("Message")
    raise AssertionError(
        "the call was ACCEPTED where real AWS rejects it — there is no error code to compare"
    )


#: Codes AWS answers while a dependency of the resource is still being released.
_BUSY_CODES = (
    "DependencyViolation", "DeleteConflict", "InvalidDBInstanceState",
    "InvalidDBSubnetGroupStateFault", "InvalidDBSubnetGroupState",
)


def _retry_delete(fn, *tolerated_codes, timeout_s=1200, interval_s=2, what=""):
    """Delete something: done on its not-found codes, retried while a dependency still holds it
    (_BUSY_CODES) to the deadline, and every other error raised."""
    deadline = time.monotonic() + timeout_s
    while True:
        try:
            fn()
            return
        except ClientError as exc:
            code = exc.response.get("Error", {}).get("Code")
            if code in tolerated_codes:
                return
            if code not in _BUSY_CODES:
                raise
            if time.monotonic() >= deadline:
                raise RuntimeError(f"{what or fn!r} not deleted, last error {code!r}") from exc
        time.sleep(interval_s)


def _network(ctx, port):
    """A security group admitting only the in-VPC runner and a DB subnet group over the shared
    network's private subnets in two AZs; a DB subnet group needs two zones even for a single-AZ
    instance."""
    ec2 = ctx.client("ec2")
    rds = ctx.client("rds")
    net = ctx.network()
    azs = sorted(net.private_subnets)
    assert len(azs) >= 2, (
        f"a DB subnet group needs subnets in at least 2 availability zones; the shared network "
        f"offers private subnets in {azs!r}"
    )
    vpc_id = net.vpc_id
    subnet_ids = [net.private_subnets[az] for az in azs[:2]]

    sg_id = ec2.create_security_group(
        GroupName=ctx.unique_name("sim2real-behav-sg-"),
        Description="sim2real RDS single-AZ failover-refusal data-plane connectivity",
        VpcId=vpc_id,
        TagSpecifications=[{"ResourceType": "security-group", "Tags": _TAGS}],
    )["GroupId"]
    ctx.on_cleanup(
        lambda: _retry_delete(
            lambda: _delete_net(ec2, "delete_security_group", GroupId=sg_id),
            "InvalidGroup.NotFound",
            what=f"security group {sg_id}",
        )
    )
    ec2.authorize_security_group_ingress(
        GroupId=sg_id,
        IpPermissions=[ctx.private_ingress(port)],
    )

    group_name = ctx.unique_name("sim2real-behav-subnets-")
    rds.create_db_subnet_group(
        DBSubnetGroupName=group_name,
        DBSubnetGroupDescription="sim2real RDS single-AZ failover-refusal subnets",
        SubnetIds=subnet_ids,
        Tags=_TAGS,
    )
    ctx.on_cleanup(
        lambda: _retry_delete(
            lambda: rds.delete_db_subnet_group(DBSubnetGroupName=group_name),
            "DBSubnetGroupNotFoundFault",
            what=f"db subnet group {group_name}",
        )
    )
    return group_name, sg_id, azs[:2]


def _instance(rds, inst_id):
    """DescribeDBInstances for one id, or None when it no longer exists."""
    try:
        return rds.describe_db_instances(DBInstanceIdentifier=inst_id)["DBInstances"][0]
    except ClientError as exc:
        if exc.response.get("Error", {}).get("Code") == "DBInstanceNotFound":
            return None
        raise


def _delete_instance(rds, inst_id):
    """Delete the instance and its automated backups, then wait for it to disappear."""
    _retry_delete(
        lambda: rds.delete_db_instance(
            DBInstanceIdentifier=inst_id, SkipFinalSnapshot=True, DeleteAutomatedBackups=True
        ),
        "DBInstanceNotFound",
        what=f"db instance {inst_id}",
    )
    _poll_until(
        lambda: _instance(rds, inst_id),
        lambda i: i is None,
        timeout_s=1500,
        interval_s=20,
        description=f"db instance {inst_id} disappearing so its subnet group can be torn down",
    )


def _default_engine_version(rds, engine):
    """The engine's current default major/minor. Derived, never pinned: the default moves."""
    versions = rds.describe_db_engine_versions(Engine=engine, DefaultOnly=True).get(
        "DBEngineVersions", []
    )
    assert versions, f"no default {engine!r} engine version is orderable in {rds.meta.region_name}"
    return versions[0]["EngineVersion"]


def _orderable_class(rds, engine, version):
    """The smallest orderable instance class, derived from the target's own answer."""
    classes = set()
    for page in rds.get_paginator("describe_orderable_db_instance_options").paginate(
        Engine=engine, EngineVersion=version
    ):
        for opt in page.get("OrderableDBInstanceOptions", []):
            classes.add(opt["DBInstanceClass"])
    for want in ("db.t4g.micro", "db.t3.micro", "db.t4g.small", "db.t3.small"):
        if want in classes:
            return want
    raise AssertionError(
        f"no small orderable instance class for {engine} {version} in {rds.meta.region_name}; "
        f"offered {sorted(classes)!r}"
    )


def _pg_connect(host, port, dbname, password):
    """Open a real postgres session; a missing psycopg raises ImportError, a runner fault."""
    import psycopg
    conn = psycopg.connect(
        host=host, port=int(port), user=_USER, password=password, dbname=dbname,
        connect_timeout=20,
        cursor_factory=psycopg.ClientCursor,
    )
    conn.autocommit = True
    return conn


def _pg_connect_with_retry(host, port, dbname, password, *, budget_s=600, interval_s=10):
    """A fresh session per attempt, under a deadline.

    A restart or promotion kills the old socket, so only a new connection sees the current engine.
    """
    deadline = time.monotonic() + budget_s
    last = None
    while True:
        try:
            return _pg_connect(host, port, dbname, password)
        except ImportError:
            raise
        except Exception as exc:  # noqa: BLE001 — engine warm-up / restart, retried below
            last = exc
            if time.monotonic() >= deadline:
                raise AssertionError(
                    f"no postgres session could be opened to {host}:{port} within {budget_s}s, so "
                    f"the endpoint is not serving: {last!r}"
                ) from last
            time.sleep(interval_s)


def _sql_rows(conn, statement):
    """Execute one statement; return its rows ([] when it produces no result set)."""
    cur = conn.cursor()
    try:
        cur.execute(statement)
        if cur.description is None:
            return []
        return [tuple(r) for r in cur.fetchall()]
    finally:
        cur.close()


def _engine_start(host, port, dbname, password):
    """The serving engine's start time, read over a fresh connection.

    No RDS API field reports whether the engine restarted or was replaced.
    """
    conn = _pg_connect_with_retry(host, port, dbname, password)
    try:
        rows = _sql_rows(conn, "SELECT pg_postmaster_start_time()")
        assert len(rows) == 1 and rows[0][0] is not None, (
            f"the engine start time query must return one non-null row; got {rows!r}"
        )
        return rows[0][0]
    finally:
        conn.close()


def _engine_start_or_none(host, port, dbname, password):
    """One read of the engine start time, or None while the engine refuses sessions."""
    try:
        conn = _pg_connect(host, port, dbname, password)
    except ImportError:
        raise
    except Exception:  # noqa: BLE001 — the engine is down mid-restart; that is the poll's subject
        return None
    try:
        rows = _sql_rows(conn, "SELECT pg_postmaster_start_time()")
        return rows[0][0] if rows else None
    except Exception:  # noqa: BLE001 — a session torn down mid-restart, same subject
        return None
    finally:
        conn.close()
# ===== end helpers =====


@tags("axis:rejection", "cap:c2", "cap:c4", "concern:data-plane", "concern:negative-classes",
      "dp:native", "net:private", "plane:data")
def run(ctx) -> None:
    """RebootDBInstance(ForceFailover=True) on a single-AZ instance fails with InvalidParameterValue
    and leaves zone, engine start time and rows unchanged; a plain reboot restarts the engine.
    Reference: https://docs.aws.amazon.com/AmazonRDS/latest/UserGuide/USER_RebootInstance.html"""
    rds = ctx.client("rds")
    engine = "postgres"
    version = _default_engine_version(rds, engine)
    klass = _orderable_class(rds, engine, version)
    password = _password()

    subnet_group, sg_id, azs = _network(ctx, 5432)

    inst_id = ctx.unique_name("sim2real-behav-saz-")
    rds.create_db_instance(
        DBInstanceIdentifier=inst_id,
        DBInstanceClass=klass,
        Engine=engine,
        EngineVersion=version,
        MasterUsername=_USER,
        MasterUserPassword=password,
        DBName=_DB,
        AllocatedStorage=20,
        StorageType="gp2",
        MultiAZ=False,
        PubliclyAccessible=False,
        DBSubnetGroupName=subnet_group,
        VpcSecurityGroupIds=[sg_id],
        BackupRetentionPeriod=0,
        DeletionProtection=False,
        Tags=_TAGS,
    )
    # Registered LAST -> torn down FIRST, before the subnet group and the SG.
    ctx.on_cleanup(lambda: _delete_instance(rds, inst_id))

    before = _poll_until(
        lambda: _instance(rds, inst_id),
        lambda i: i is not None and i.get("DBInstanceStatus") == "available",
        timeout_s=1500,
        interval_s=20,
        description=f"single-AZ instance {inst_id} reaching 'available'",
    )
    assert before["MultiAZ"] is False, (
        f"this check needs a single-AZ instance — the one thing it breaks; MultiAZ="
        f"{before['MultiAZ']!r}"
    )
    assert not before.get("SecondaryAvailabilityZone"), (
        f"a single-AZ instance must have no standby zone; it reports "
        f"{before.get('SecondaryAvailabilityZone')!r}"
    )
    original_az = before["AvailabilityZone"]
    assert original_az in azs, (
        f"the instance must land in the subnet group this check built ({azs!r}); it is in "
        f"{original_az!r}"
    )
    endpoint = before["Endpoint"]["Address"]
    port = before["Endpoint"]["Port"]
    endpoint_dial, port_dial = ctx.endpoint_host(endpoint, int(port))

    # --- Two rows and the engine's start time, before anything is asked of the service.
    conn = _pg_connect_with_retry(endpoint_dial, port_dial, _DB, password)
    try:
        _sql_rows(conn, f"CREATE TABLE {_TABLE} (id INT PRIMARY KEY, val TEXT NOT NULL)")
        _sql_rows(conn, f"INSERT INTO {_TABLE} (id, val) VALUES (1, 'alpha'), (2, 'beta')")
        seeded = _sql_rows(conn, f"SELECT id, val FROM {_TABLE} ORDER BY id")
        assert seeded == _ROWS, f"the rows the refusal must not disturb were not committed: {seeded!r}"
    finally:
        conn.close()
    start_before = _engine_start(endpoint_dial, port_dial, _DB, password)

    # --- (1) The refusal, with the exact code.
    code, message = _error_detail(
        lambda: rds.reboot_db_instance(DBInstanceIdentifier=inst_id, ForceFailover=True)
    )
    assert code == "InvalidParameterValue", (
        f"ForceFailover on a single-AZ instance must be refused with InvalidParameterValue — "
        f"there is no standby to promote; got {code!r}"
    )
    no_standby = (
        "ForceFailover cannot be specified since the instance is not configured for either "
        "MultiAZ or High Availability"
    )
    assert message == no_standby, (
        f"the refusal must say why: no Multi-AZ or High Availability standby; expected "
        f"{no_standby!r}, got {message!r}"
    )

    # --- (2) The effect is absent, on the control plane AND on the engine itself.
    unmoved = _instance(rds, inst_id)
    assert unmoved is not None, f"instance {inst_id} vanished after a refused request"
    assert unmoved["DBInstanceStatus"] == "available", (
        f"a refused ForceFailover must not change the instance's status; it is "
        f"{unmoved['DBInstanceStatus']!r}"
    )
    assert unmoved["MultiAZ"] is False, (
        f"a refused ForceFailover must not convert the instance to Multi-AZ; MultiAZ="
        f"{unmoved['MultiAZ']!r}"
    )
    assert not unmoved.get("SecondaryAvailabilityZone"), (
        f"a refused ForceFailover must not mint a standby; SecondaryAvailabilityZone="
        f"{unmoved.get('SecondaryAvailabilityZone')!r}"
    )
    assert unmoved["AvailabilityZone"] == original_az, (
        f"no write role may move: the instance was in {original_az!r} and is now in "
        f"{unmoved['AvailabilityZone']!r}"
    )
    start_after_refusal = _engine_start(endpoint_dial, port_dial, _DB, password)
    assert start_after_refusal == start_before, (
        f"the refused ForceFailover restarted or replaced the engine behind {endpoint!r}: "
        f"the engine start time moved from {start_before!r} to {start_after_refusal!r}. A "
        f"rejected request must leave the running database completely untouched."
    )
    conn = _pg_connect_with_retry(endpoint_dial, port_dial, _DB, password)
    try:
        intact = _sql_rows(conn, f"SELECT id, val FROM {_TABLE} ORDER BY id")
        assert intact == _ROWS, (
            f"the rows committed before the refused failover are no longer intact: {intact!r}"
        )
    finally:
        conn.close()

    # --- Positive control, same instance, same file: the plain reboot IS accepted, and it really
    # restarts the engine. Without this leg, leg (2) is also satisfied by an instance on which
    # every reboot is broken.
    rds.reboot_db_instance(DBInstanceIdentifier=inst_id)
    # Polled on the ENGINE's own clock, not on DBInstanceStatus: 'rebooting' is a window that can
    # open and close between two describes, while an engine start time that has advanced is a
    # fact that stays true once observed.
    start_after_reboot = _poll_until(
        lambda: _engine_start_or_none(endpoint_dial, port_dial, _DB, password),
        lambda t: t is not None and t > start_before,
        timeout_s=900,
        interval_s=20,
        description=(
            f"the accepted plain reboot restarting the engine behind {endpoint!r} "
            f"(the engine start time advancing past {start_before!r})"
        ),
    )
    settled = _poll_until(
        lambda: _instance(rds, inst_id),
        lambda i: i is not None and i.get("DBInstanceStatus") == "available",
        timeout_s=900,
        interval_s=20,
        description=f"instance {inst_id} returning to 'available' after the plain reboot",
    )
    assert settled["AvailabilityZone"] == original_az, (
        f"a plain reboot must not move the instance's zone either: {original_az!r} -> "
        f"{settled['AvailabilityZone']!r}"
    )
    assert start_after_reboot > start_before, (
        f"the positive-control reboot did not restart the engine, so the refusal above proves "
        f"nothing: the engine start time was {start_before!r} and is {start_after_reboot!r}"
    )
    conn = _pg_connect_with_retry(endpoint_dial, port_dial, _DB, password)
    try:
        durable = _sql_rows(conn, f"SELECT id, val FROM {_TABLE} ORDER BY id")
        assert durable == _ROWS, (
            f"the rows must survive the positive-control reboot too; the restarted engine returns "
            f"{durable!r}"
        )
    finally:
        conn.close()


# A resource in this VPC deletes asynchronously and its ENIs linger, so an immediate
# DeleteSecurityGroup fails with DependencyViolation. Wait (bounded)
# for the ENIs to go, retry DependencyViolation in the same window, and name any ENIs left.
_NET_TEARDOWN_S = 1260.0
_NET_ENI_FILTER = {"VpcId": "vpc-id", "SubnetId": "subnet-id", "GroupId": "group-id"}
_NET_DEADLINES: dict = {}


def _delete_net(client, op, **ident):
    import time as _time

    from botocore.exceptions import ClientError as _ClientError

    held = _NET_DEADLINES.get(id(client))
    if held is None or held[0] is not client:
        held = _NET_DEADLINES[id(client)] = (client, _time.monotonic() + _NET_TEARDOWN_S)
    deadline = held[1]
    flt = [{"Name": _NET_ENI_FILTER[k], "Values": [v]} for k, v in ident.items() if k in _NET_ENI_FILTER]
    while _net_enis(client, flt) and _time.monotonic() < deadline:
        _time.sleep(2)
    while True:
        try:
            return getattr(client, op)(**ident)
        except _ClientError as exc:
            code = exc.response.get("Error", {}).get("Code", "")
            if code != "DependencyViolation":
                raise
            if _time.monotonic() >= deadline:
                # Same exception type and code, so a caller catching ClientError still collects it.
                raise type(exc)(
                    {**exc.response, "Error": {**exc.response.get("Error", {}), "Message": (
                        f"{op}({ident}): DependencyViolation after {_NET_TEARDOWN_S}s; "
                        f"ENIs still attached: {_net_enis(client, flt)}"
                    )}},
                    exc.operation_name,
                ) from exc
        _time.sleep(2)


def _net_enis(client, flt):
    from botocore.exceptions import ClientError as _ClientError

    if not flt:
        return []
    try:
        enis = client.describe_network_interfaces(Filters=flt)["NetworkInterfaces"]
    except _ClientError:
        return []  # a diagnostic only: the delete itself still reports its own failure
    return [f"{e['NetworkInterfaceId']}:{e.get('InterfaceType') or e.get('Description', '')[:40]}" for e in enis]


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
