"""failover-multi-az-instance-keeps-the-endpoint-writable-and-the-rows."""

from __future__ import annotations

import secrets
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "failover-multi-az-instance-keeps-the-endpoint-writable-and-the-rows"
GROUP = "high-availability"
SERVICES = ["rds"]

_DB = "simparitydb"
_USER = "sim2real"
_TABLE = "sim2real_maz_failover"
_ROWS = [(1, "alpha"), (2, "beta"), (3, "gamma")]
_TAGS = [
    {"Key": "sim2real:managed", "Value": "true"},
    {"Key": "sim2real:prefix", "Value": "sim2real-behav"},
    {"Key": "sim2real", "Value": "multi-az-failover-durability"},
]


# ===== helpers =====
def _password() -> str:
    """A per-run generated admin password, so no credential-shaped literal is checked in."""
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
    network's private subnets in two AZs."""
    ec2 = ctx.client("ec2")
    rds = ctx.client("rds")
    net = ctx.network()
    azs = sorted(net.private_subnets)
    assert len(azs) >= 2, (
        f"a Multi-AZ DB instance needs at least 2 available availability zones; the shared "
        f"network offers private subnets in {azs!r}"
    )
    vpc_id = net.vpc_id
    subnet_ids = [net.private_subnets[az] for az in azs[:2]]

    sg_id = ec2.create_security_group(
        GroupName=ctx.unique_name("sim2real-behav-sg-"),
        Description="sim2real RDS Multi-AZ failover data-plane connectivity",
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
        DBSubnetGroupDescription="sim2real RDS Multi-AZ failover subnets",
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
    """Delete the instance AND its automated backups, then wait for it to disappear so its
    subnet group can be torn down. Registered last -> runs first under LIFO."""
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


def _multi_az_capable_class(rds, engine, version):
    """The smallest orderable instance class that this region reports as Multi-AZ capable."""
    classes = set()
    for page in rds.get_paginator("describe_orderable_db_instance_options").paginate(
        Engine=engine, EngineVersion=version
    ):
        for opt in page.get("OrderableDBInstanceOptions", []):
            if opt.get("MultiAZCapable"):
                classes.add(opt["DBInstanceClass"])
    for want in ("db.t4g.micro", "db.t3.micro", "db.t4g.small", "db.t3.small"):
        if want in classes:
            return want
    raise AssertionError(
        f"no small Multi-AZ-capable instance class for {engine} {version} in "
        f"{rds.meta.region_name}; offered {sorted(classes)!r}"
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
    """A fresh session per attempt, under a deadline: the Multi-AZ endpoint is a CNAME repointed at
    the promoted node, so the node reached is decided once per connection."""
    deadline = time.monotonic() + budget_s
    last = None
    while True:
        try:
            return _pg_connect(host, port, dbname, password)
        except ImportError:
            raise
        except Exception as exc:  # noqa: BLE001 — endpoint repointing / warm-up, retried below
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
# ===== end helpers =====


@tags("axis:happy-path", "cap:c2", "cap:c4", "concern:data-plane", "dp:native", "net:private", "plane:data")
def run(ctx) -> None:
    """A forced failover on a Multi-AZ DB instance swaps the AZs and keeps the endpoint address,
    and SQL through it shows a primary that kept every committed row and accepts a new write.
    """
    rds = ctx.client("rds")
    engine = "postgres"
    version = _default_engine_version(rds, engine)
    klass = _multi_az_capable_class(rds, engine, version)
    password = _password()

    subnet_group, sg_id, azs = _network(ctx, 5432)

    inst_id = ctx.unique_name("sim2real-behav-maz-")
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
        MultiAZ=True,
        PubliclyAccessible=False,
        DBSubnetGroupName=subnet_group,
        VpcSecurityGroupIds=[sg_id],
        BackupRetentionPeriod=1,  # Multi-AZ requires automated backups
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
        description=f"Multi-AZ instance {inst_id} reaching 'available'",
    )
    assert before["MultiAZ"] is True, (
        f"the instance must be provisioned Multi-AZ for a failover to have anywhere to go; "
        f"MultiAZ={before['MultiAZ']!r}"
    )
    # The standby mirror can finish just after the primary reports 'available', so poll for the
    # field rather than treating one absent read as definitive.
    before = _poll_until(
        lambda: _instance(rds, inst_id),
        lambda i: i is not None and bool(i.get("SecondaryAvailabilityZone")),
        timeout_s=600,
        interval_s=20,
        description=f"Multi-AZ instance {inst_id} reporting a SecondaryAvailabilityZone",
    )
    primary_az = before["AvailabilityZone"]
    standby_az = before["SecondaryAvailabilityZone"]
    assert primary_az in azs and standby_az in azs, (
        f"both AZs must come from the subnet group this check built ({azs!r}); the instance "
        f"reports primary {primary_az!r} and standby {standby_az!r}"
    )
    assert primary_az != standby_az, (
        f"a Multi-AZ instance's standby must be in a different zone; both are {primary_az!r}"
    )
    endpoint = before["Endpoint"]["Address"]
    port = before["Endpoint"]["Port"]
    endpoint_dial, port_dial = ctx.endpoint_host(endpoint, int(port))

    # --- Commit three rows through the endpoint, before any failover.
    conn = _pg_connect_with_retry(endpoint_dial, port_dial, _DB, password)
    try:
        _sql_rows(conn, f"CREATE TABLE {_TABLE} (id INT PRIMARY KEY, val TEXT NOT NULL)")
        _sql_rows(
            conn,
            f"INSERT INTO {_TABLE} (id, val) VALUES (1, 'alpha'), (2, 'beta'), (3, 'gamma')",
        )
        seeded = _sql_rows(conn, f"SELECT id, val FROM {_TABLE} ORDER BY id")
        assert seeded == _ROWS, (
            f"the rows that must survive the failover were not committed first: {seeded!r}"
        )
    finally:
        conn.close()

    # --- The failover. RebootDBInstance(ForceFailover=True) is the documented way to move the
    # write role on a classic Multi-AZ instance; there is no FailoverDBInstance API.
    rds.reboot_db_instance(DBInstanceIdentifier=inst_id, ForceFailover=True)
    after = _poll_until(
        lambda: _instance(rds, inst_id),
        lambda i: (
            i is not None
            and i.get("DBInstanceStatus") == "available"
            and i.get("AvailabilityZone") == standby_az
        ),
        timeout_s=1200,
        interval_s=20,
        description=(
            f"instance {inst_id} returning to 'available' with its primary in the former standby "
            f"zone {standby_az!r}"
        ),
    )
    assert after["AvailabilityZone"] == standby_az, (
        f"the write role did not move zones: primary was {primary_az!r}, standby was "
        f"{standby_az!r}, primary is now {after['AvailabilityZone']!r}"
    )
    assert after["SecondaryAvailabilityZone"] == primary_az, (
        f"the former primary zone must become the standby zone; the instance reports "
        f"{after['SecondaryAvailabilityZone']!r}"
    )
    assert after["Endpoint"]["Address"] == endpoint, (
        f"a Multi-AZ failover must keep the same endpoint address — every client depends on it; "
        f"it moved from {endpoint!r} to {after['Endpoint']['Address']!r}"
    )

    # --- The data plane after the promotion: same address, writable, nothing lost.
    conn = _pg_connect_with_retry(endpoint_dial, port_dial, _DB, password, budget_s=600)
    try:
        in_recovery = _sql_rows(conn, "SELECT pg_is_in_recovery()")
        assert in_recovery == [(False,)], (
            f"the endpoint must serve a PRIMARY after the failover, but the node behind "
            f"{endpoint!r} reports pg_is_in_recovery() = {in_recovery!r}"
        )
        survived = _sql_rows(conn, f"SELECT id, val FROM {_TABLE} ORDER BY id")
        assert survived == _ROWS, (
            f"rows committed before the failover were lost: the promoted node returns "
            f"{survived!r}, expected {_ROWS!r}"
        )
        _sql_rows(conn, f"INSERT INTO {_TABLE} (id, val) VALUES (4, 'delta')")
        fresh = _sql_rows(conn, f"SELECT id, val FROM {_TABLE} WHERE id = 4")
        assert fresh == [(4, "delta")], (
            f"the promoted node will not accept a new write through {endpoint!r}: {fresh!r}"
        )
        total = _sql_rows(conn, f"SELECT count(*) FROM {_TABLE}")
        assert total == [(4,)], (
            f"the promoted node must hold the three pre-failover rows plus the new one; it holds "
            f"{total!r}"
        )
    finally:
        conn.close()


# EC2 network teardown waits for AWS-managed ENIs to leave before it deletes. A load balancer,
# directory, endpoint, cluster, function or instance in this VPC deletes ASYNCHRONOUSLY: its delete
# returns while its ENIs still sit in the subnet / security group, so an immediate DeleteSubnet /
# DeleteSecurityGroup / DeleteVpc fails with DependencyViolation. So wait (bounded) for the ENIs to
# go, retry DependencyViolation inside the same window, and raise naming the ENIs still attached.
# The window is shared by all of one check's network deletes and fits an 1800s cleanup budget.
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
