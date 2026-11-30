"""delete-instance-with-deletion-protection-rejected-rows-still-queryable."""

from __future__ import annotations

import secrets
import string
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags
from fidelity_tests_runner import RequiredToolMissing

CHECK = "delete-instance-with-deletion-protection-rejected-rows-still-queryable"
GROUP = 'overly-permissive'
SERVICES = ['rds']

_DB = "simparitydb"
_USER = "sim2real"
#: Generated per process, never a literal.
_PASS = "".join(secrets.choice(string.ascii_letters + string.digits) for _ in range(24))
_TABLE = "sim2real_protected"
_ROWS = [(1, "alpha"), (2, "beta"), (3, "gamma")]
_ERR_PROTECTED = "InvalidParameterCombination"
_ERR_GONE = "DBInstanceNotFound"
_TAGS = [
    {"Key": "sim2real:managed", "Value": "true"},
    {"Key": "sim2real:prefix", "Value": "sim2real-behav"},
    {"Key": "sim2real", "Value": "deletion-protection-rows-survive"},
]


# ===== helpers =====
def _poll(fn, pred, *, timeout_s, interval_s=15):
    """Poll fn() until pred(value) or the deadline; returns the last value seen."""
    deadline = time.monotonic() + timeout_s
    val = fn()
    while not pred(val):
        if time.monotonic() >= deadline:
            return val
        time.sleep(interval_s)
        val = fn()
    return val


def _client_error(fn) -> tuple[str, int, str]:
    """(code, HTTP status, message) of the ClientError fn() raises; AssertionError on success."""
    try:
        resp = fn()
    except ClientError as exc:
        return (
            exc.response["Error"]["Code"],
            exc.response["ResponseMetadata"]["HTTPStatusCode"],
            exc.response["Error"].get("Message") or "",
        )
    raise AssertionError(f"the call was expected to be REJECTED but succeeded, returning {resp!r}")


def _instance(rds, inst_id):
    """DescribeDBInstances for one id, or None when it no longer exists."""
    try:
        return rds.describe_db_instances(DBInstanceIdentifier=inst_id)["DBInstances"][0]
    except ClientError as exc:
        if exc.response.get("Error", {}).get("Code") == _ERR_GONE:
            return None
        raise


def _wait_instance_available(rds, inst_id, *, timeout_s=1200):
    """Poll a DB instance to 'available' and return its describe payload."""
    inst = _poll(
        lambda: _instance(rds, inst_id),
        lambda i: i is not None and i.get("DBInstanceStatus") == "available",
        timeout_s=timeout_s,
    )
    assert inst is not None, f"DB instance {inst_id} vanished while waiting for 'available'"
    assert inst["DBInstanceStatus"] == "available", (
        f"DB instance {inst_id} did not reach 'available' within {timeout_s}s; "
        f"last status {inst['DBInstanceStatus']!r}"
    )
    return inst


def _force_delete_instance(rds, inst_id, *, wait_s=1200):
    """Teardown for a possibly-protected instance: clear DeletionProtection, delete, wait it out.

    Each step runs even when an earlier one failed, and the teardown then raises naming every
    failed step: a delete that trips over DeletionProtection must never leak a billable instance
    in silence. Both calls are retried while the instance is still creating or modifying.
    """
    failures = []
    if _instance(rds, inst_id) is None:
        return
    deadline = time.monotonic() + 900
    while True:
        try:
            rds.modify_db_instance(
                DBInstanceIdentifier=inst_id, DeletionProtection=False, ApplyImmediately=True
            )
            break
        except ClientError as exc:
            code = exc.response.get("Error", {}).get("Code")
            if code == _ERR_GONE:
                return
            if code != "InvalidDBInstanceState" or time.monotonic() >= deadline:
                failures.append(f"clear DeletionProtection: {code}")
                break
            time.sleep(20)
    if failures:
        # Still protected: every delete would be refused, so report it now.
        raise RuntimeError(f"DB instance {inst_id} teardown failed: " + "; ".join(failures))
    deadline = time.monotonic() + 900
    while True:
        try:
            rds.delete_db_instance(
                DBInstanceIdentifier=inst_id,
                SkipFinalSnapshot=True,
                DeleteAutomatedBackups=True,
            )
            break
        except ClientError as exc:
            code = exc.response.get("Error", {}).get("Code")
            if code == _ERR_GONE:
                break
            if code not in ("InvalidDBInstanceState", _ERR_PROTECTED) or time.monotonic() >= deadline:
                failures.append(f"delete: {code}")
                break
            time.sleep(20)
    last = _poll(
        lambda: _instance(rds, inst_id), lambda i: i is None, timeout_s=wait_s, interval_s=20
    )
    if last is not None:
        failures.append(f"still {last.get('DBInstanceStatus')!r} {wait_s}s after delete")
    if failures:
        raise RuntimeError(f"DB instance {inst_id} teardown failed: " + "; ".join(failures))


def _delete_sg(ec2, sg_id, *, timeout_s=900):
    """Delete a security group, retrying while a deleting DB instance still holds it."""
    deadline = time.monotonic() + timeout_s
    while True:
        try:
            ec2.delete_security_group(GroupId=sg_id)
            return
        except ClientError as exc:
            code = exc.response.get("Error", {}).get("Code")
            if code == "InvalidGroup.NotFound":
                return
            if code != "DependencyViolation" or time.monotonic() >= deadline:
                raise
        time.sleep(2)


def _open_sg(ctx, port):
    """A security group in the shared network admitting only the in-VPC runner on TCP *port*,
    tagged at creation."""
    ec2 = ctx.client("ec2")
    sg_id = ec2.create_security_group(
        GroupName=ctx.unique_name("sim2real-behav-sg-"),
        Description="sim2real RDS data-plane connectivity",
        VpcId=ctx.network().vpc_id,
        TagSpecifications=[{"ResourceType": "security-group", "Tags": _TAGS}],
    )["GroupId"]
    ctx.on_cleanup(lambda: _delete_sg(ec2, sg_id))
    ec2.authorize_security_group_ingress(GroupId=sg_id, IpPermissions=[ctx.private_ingress(port)])
    return sg_id


def _pg_connect(host, port, dbname):
    """Open a real postgres connection; a missing psycopg is a runner prerequisite."""
    try:
        import psycopg
    except ImportError as exc:
        raise RequiredToolMissing(["psycopg"]) from exc
    conn = psycopg.connect(
        host=host, port=int(port), user=_USER, password=_PASS,
        dbname=dbname, connect_timeout=30,
        cursor_factory=psycopg.ClientCursor,
    )
    conn.autocommit = True
    return conn


def _pg_connect_with_retry(host, port, dbname, *, budget_s=420):
    """_pg_connect with retry: a just-available endpoint refuses connections briefly. A
    connection that never succeeds is an AssertionError, never a skip."""
    deadline = time.monotonic() + budget_s
    last = None
    while True:
        try:
            return _pg_connect(host, port, dbname)
        except (AssertionError, RequiredToolMissing):
            raise
        except Exception as exc:  # noqa: BLE001 — endpoint/SG warm-up, retried below
            last = exc
            if time.monotonic() >= deadline:
                raise AssertionError(
                    f"DATAPLANE_UNIMPLEMENTED: could not open a SQL connection to postgres at "
                    f"{host}:{port} within "
                    f"{budget_s}s: {last!r}"
                ) from last
            time.sleep(2)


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


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:native",
      "net:private", "plane:data")
def run(ctx) -> None:
    """A DeleteDBInstance refused by DeletionProtection (InvalidParameterCombination) leaves the
    instance available with its committed rows queryable on a new connection, and once the flag
    is cleared the identical delete succeeds, so the refusal was the flag."""
    rds = ctx.client("rds")
    engine = "postgres"

    sg_id = _open_sg(ctx, 5432)
    inst_id = ctx.unique_name("sim2real-behav-inst-")
    subnet_group = _network_db_subnet_group(ctx, rds)
    rds.create_db_instance(
        DBInstanceIdentifier=inst_id,
        Engine=engine,
        DBInstanceClass="db.t4g.micro",
        AllocatedStorage=20,
        MasterUsername=_USER,
        MasterUserPassword=_PASS,
        DBName=_DB,
        BackupRetentionPeriod=0,
        PubliclyAccessible=False,
        VpcSecurityGroupIds=[sg_id],
        DeletionProtection=True,
        Tags=_TAGS,
        DBSubnetGroupName=subnet_group,
    )
    ctx.on_cleanup(lambda: _force_delete_instance(rds, inst_id, wait_s=1200))

    inst = _wait_instance_available(rds, inst_id)
    addr, port = ctx.endpoint_host(inst["Endpoint"]["Address"], inst["Endpoint"]["Port"])
    assert inst["DeletionProtection"] is True, (
        f"the instance must be created protected, otherwise the refusal below proves nothing; "
        f"DeletionProtection is {inst['DeletionProtection']!r}"
    )

    conn = _pg_connect_with_retry(addr, port, _DB)
    try:
        _sql_rows(conn, f"CREATE TABLE {_TABLE} (id INT PRIMARY KEY, val TEXT NOT NULL)")
        _sql_rows(
            conn,
            f"INSERT INTO {_TABLE} (id, val) VALUES (1, 'alpha'), (2, 'beta'), (3, 'gamma')",
        )
        seeded = _sql_rows(conn, f"SELECT id, val FROM {_TABLE} ORDER BY id")
        assert seeded == _ROWS, f"the rows to be protected were not committed: {seeded!r}"
    finally:
        conn.close()

    # --- (a) break exactly one thing: delete a protected instance.
    code, status, message = _client_error(
        lambda: rds.delete_db_instance(DBInstanceIdentifier=inst_id, SkipFinalSnapshot=True)
    )
    assert (code, status) == (_ERR_PROTECTED, 400), (
        f"expected ({_ERR_PROTECTED!r}, 400) deleting a DeletionProtection=True instance, "
        f"got ({code!r}, {status})"
    )
    assert message == (
        "Cannot delete protected DB Instance, please disable deletion protection and try again."
    ), message

    # --- (b) the effect is absent: the database is still there, with its data, on a NEW session.
    described = _instance(rds, inst_id)
    assert described is not None, (
        "the refused delete removed the instance record anyway — DescribeDBInstances now reports "
        f"{_ERR_GONE}"
    )
    assert described["DBInstanceStatus"] == "available", (
        f"the refused delete moved the instance out of 'available': "
        f"{described['DBInstanceStatus']!r}"
    )
    conn = _pg_connect_with_retry(addr, port, _DB, budget_s=180)
    try:
        rows = _sql_rows(conn, f"SELECT id, val FROM {_TABLE} ORDER BY id")
        assert rows == _ROWS, (
            f"the refused delete disturbed the data it was supposed to protect: {rows!r}"
        )
    finally:
        conn.close()

    # --- (c) positive control: clear the one thing that was broken and the SAME call must work.
    rds.modify_db_instance(
        DBInstanceIdentifier=inst_id, DeletionProtection=False, ApplyImmediately=True
    )
    cleared = _poll(
        lambda: _instance(rds, inst_id),
        lambda i: i is not None and i.get("DeletionProtection") is False,
        timeout_s=600,
    )
    assert cleared is not None and cleared["DeletionProtection"] is False, (
        f"DeletionProtection never cleared; last describe reports "
        f"{(cleared or {}).get('DeletionProtection')!r}"
    )

    rds.delete_db_instance(DBInstanceIdentifier=inst_id, SkipFinalSnapshot=True)
    gone = _poll(lambda: _instance(rds, inst_id), lambda i: i is None, timeout_s=1200,
                 interval_s=20)
    assert gone is None, (
        f"after DeletionProtection was cleared the same DeleteDBInstance call must actually remove "
        f"the instance; it is still {gone.get('DBInstanceStatus')!r}"
    )
    code, status, message = _client_error(
        lambda: rds.describe_db_instances(DBInstanceIdentifier=inst_id)
    )
    assert (code, status) == (_ERR_GONE, 404), (
        f"the deleted instance must be unresolvable with ({_ERR_GONE!r}, 404); "
        f"got ({code!r}, {status})"
    )
    assert message == f"DBInstance {inst_id} not found.", (
        f"expected the not-found message to name {inst_id!r}, got {message!r}"
    )
    listed = rds.describe_db_instances(
        Filters=[{"Name": "db-instance-id", "Values": [inst_id]}]
    )["DBInstances"]
    assert listed == [], f"filtered describe still lists the deleted instance: {len(listed)} row(s)"
    code, status, message = _client_error(
        lambda: rds.modify_db_instance(
            DBInstanceIdentifier=inst_id, DeletionProtection=True, ApplyImmediately=True
        )
    )
    assert (code, status) == (_ERR_GONE, 404), (
        f"modify on the deleted instance: expected ({_ERR_GONE!r}, 404), got ({code!r}, {status})"
    )
    assert message == f"DB instance not found: {inst_id}", message


def _network_db_subnet_group(ctx, client) -> str:
    """A DB subnet group over the run's shared network's private subnets, deleted once nothing uses it."""
    name = ctx.unique_name("sim2real-net-dbsg-")
    client.create_db_subnet_group(
        DBSubnetGroupName=name,
        DBSubnetGroupDescription="sim2real shared network",
        SubnetIds=ctx.network().private_subnet_ids,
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


def _delete_when_released(delete, busy_codes, gone_codes, timeout_s=1500.0, interval_s=15.0):
    """Delete a subnet group, retrying while a resource that is being deleted still uses it."""
    deadline = time.monotonic() + timeout_s
    while True:
        try:
            delete()
            return
        except ClientError as e:
            code = e.response["Error"]["Code"]
            if code in gone_codes:
                return
            if code not in busy_codes or time.monotonic() >= deadline:
                raise
        time.sleep(interval_s)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
