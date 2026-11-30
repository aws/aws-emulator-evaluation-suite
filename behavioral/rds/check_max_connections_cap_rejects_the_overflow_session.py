"""max-connections-cap-rejects-the-overflow-session."""

from __future__ import annotations

import secrets
import time
from concurrent.futures import ThreadPoolExecutor

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "max-connections-cap-rejects-the-overflow-session"
GROUP = 'parameter-group'
SERVICES = ['rds']

_DB = "simparitydb"
_USER = "sim2real"
_PASS = "S2r" + secrets.token_urlsafe(18)
_MAX_CONNECTIONS = 30
#: Hard stop for the fill loop. An engine that ignores the cap must not be allowed to open
#: connections forever — it has to FAIL, and it fails on the `refusal is None` assertion.
_PROBE_LIMIT = _MAX_CONNECTIONS + 12
_OVERFLOW_WORKERS = 4
#: The refusal an unprivileged client gets when an RDS postgres instance is at its connection
#: budget (postgres 18.3, max_connections=30):
#:
#:   FATAL:  remaining connection slots are reserved for roles with privileges of the
#:           "rds_reserved" role
#:
#: psycopg exposes no SQLSTATE for a connection-time refusal (`pgcode` and `diag.sqlstate` are
#: None), so the server's FATAL text is the assertable artifact. RDS keeps slots for its own
#: `rds_reserved` role out of `max_connections` even with `reserved_connections` = 0, so the
#: reserved-slots refusal is the one expected outcome; `_PG_TOO_MANY` is classified only so a
#: different refusal fails with a message naming it.
_PG_TOO_MANY = "sorry, too many clients already"
_PG_RESERVED = "remaining connection slots are reserved"
_REFUSED_TOO_MANY = "too_many_clients"
_REFUSED_RESERVED = "reserved_slots_only"
_TAGS = [
    {"Key": "sim2real:managed", "Value": "true"},
    {"Key": "sim2real:prefix", "Value": "sim2real-behav"},
    {"Key": "sim2real", "Value": "max-connections-cap"},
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


def _instance(rds, inst_id):
    """DescribeDBInstances for one id, or None when it no longer exists."""
    try:
        return rds.describe_db_instances(DBInstanceIdentifier=inst_id)["DBInstances"][0]
    except ClientError as exc:
        if exc.response.get("Error", {}).get("Code") == "DBInstanceNotFound":
            return None
        raise


def _wait_instance_in_sync(rds, inst_id, *, timeout_s=1200):
    """Poll a DB instance to 'available' AND its parameter group to 'in-sync'.

    Both halves matter: an instance can be `available` while the parameter group it was created
    with is still `applying`, and a check that reads pg_settings in that window measures the
    default rather than the value it set.
    """
    def _ready(i):
        if i is None or i.get("DBInstanceStatus") != "available":
            return False
        groups = i.get("DBParameterGroups") or []
        return bool(groups) and all(g.get("ParameterApplyStatus") == "in-sync" for g in groups)

    inst = _poll(lambda: _instance(rds, inst_id), _ready, timeout_s=timeout_s)
    assert inst is not None, f"DB instance {inst_id} vanished while waiting for 'available'"
    assert inst["DBInstanceStatus"] == "available", (
        f"DB instance {inst_id} did not reach 'available' within {timeout_s}s; "
        f"last status {inst['DBInstanceStatus']!r}"
    )
    statuses = [g.get("ParameterApplyStatus") for g in inst.get("DBParameterGroups") or []]
    assert statuses and all(s == "in-sync" for s in statuses), (
        f"the custom parameter group never reached 'in-sync' on {inst_id} within {timeout_s}s; "
        f"apply statuses {statuses!r}"
    )
    return inst


def _delete_instance(rds, inst_id, *, wait_s=0):
    """Delete an instance with no final snapshot, optionally waiting until it is gone so its
    security group can be released."""
    deadline = time.monotonic() + max(wait_s, 300)
    _delete_when_released(
        lambda: rds.delete_db_instance(
            DBInstanceIdentifier=inst_id, SkipFinalSnapshot=True, DeleteAutomatedBackups=True
        ),
        ("InvalidDBInstanceState",), ("DBInstanceNotFound",), timeout_s=300,
        settled=lambda: (_instance(rds, inst_id) or {}).get("DBInstanceStatus") in (None, "deleting"),
    )
    if wait_s:
        left = _poll(lambda: _instance(rds, inst_id), lambda i: i is None,
                     timeout_s=max(0.0, deadline - time.monotonic()), interval_s=2)
        if left is not None:
            raise RuntimeError(
                f"db instance {inst_id} still {left.get('DBInstanceStatus')!r} after {wait_s}s"
            )


def _delete_parameter_group(rds, pg_name, *, timeout_s=300):
    """Delete a DB parameter group, retrying while a deleting instance still references it."""
    _delete_when_released(
        lambda: rds.delete_db_parameter_group(DBParameterGroupName=pg_name),
        ("InvalidDBParameterGroupState",), ("DBParameterGroupNotFound",), timeout_s=timeout_s,
    )


def _delete_sg(ec2, sg_id, *, timeout_s=300):
    """Delete a security group, retrying DependencyViolation while a deleting DB instance holds it."""
    _delete_when_released(
        lambda: ec2.delete_security_group(GroupId=sg_id),
        ("DependencyViolation",), ("InvalidGroup.NotFound",), timeout_s=timeout_s,
    )


def _open_sg(ctx, port):
    """A shared-network security group admitting only the in-VPC runner on *port*, tagged at creation. The VPC id
    is DERIVED from a live describe and the region from ctx.region — neither is pinned."""
    ec2 = ctx.client("ec2")
    vpcs = ec2.describe_vpcs(Filters=[{"Name": "vpc-id", "Values": [ctx.network().vpc_id]}]).get("Vpcs", [])
    if not vpcs:
        raise AssertionError(f"the run's shared network {ctx.network().vpc_id} is not visible")
    sg_id = ec2.create_security_group(
        GroupName=ctx.unique_name("sim2real-behav-sg-"),
        Description="sim2real RDS data-plane connectivity",
        VpcId=vpcs[0]["VpcId"],
        TagSpecifications=[{"ResourceType": "security-group", "Tags": _TAGS}],
    )["GroupId"]
    ctx.on_cleanup(lambda: _delete_sg(ec2, sg_id))
    ec2.authorize_security_group_ingress(
        GroupId=sg_id,
        IpPermissions=[ctx.private_ingress(port)],
    )
    return sg_id


def _default_engine_version(rds, engine):
    """The engine's current default version. Derived, never pinned: the default moves."""
    versions = rds.describe_db_engine_versions(Engine=engine, DefaultOnly=True).get(
        "DBEngineVersions", []
    )
    assert versions, f"no default {engine!r} engine version is orderable in this region"
    return versions[0]


def _orderable_class(rds, engine, version):
    """The smallest orderable instance class for (engine, version) in THIS region, paginated."""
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
        f"no small orderable instance class for {engine} {version}; offered {sorted(classes)!r}"
    )


def _user_parameter(rds, pg_name, name):
    """The user-set value of one parameter in a group, from a PAGINATED describe.

    Paginated because the result is asserted on membership (behavioral rule 4): a postgres
    parameter group holds hundreds of parameters and page one is not the whole answer.
    """
    for page in rds.get_paginator("describe_db_parameters").paginate(
        DBParameterGroupName=pg_name, Source="user"
    ):
        for param in page.get("Parameters", []):
            if param.get("ParameterName") == name:
                return param
    return None


def _pg_connect(host, port, dbname):
    """Open a real postgres connection. A missing psycopg raises ImportError."""
    import psycopg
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
        except AssertionError:
            raise
        except Exception as exc:  # noqa: BLE001 — endpoint/SG warm-up, retried below
            last = exc
            if time.monotonic() >= deadline:
                raise AssertionError(
                    f"could not open a SQL connection to postgres at {host}:{port} within "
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


def _refusal_reason(exc):
    """Classify WHY the engine refused a connection, as one exact token.

    Classification happens here, once, so the assertions compare single values instead of matching
    a family of reasons; anything unrecognised comes back verbatim so the failure message names
    what really happened. See the constants at the top for why this is the assertable artifact
    rather than a SQLSTATE.
    """
    text = str(exc)
    if _PG_TOO_MANY in text:
        return _REFUSED_TOO_MANY
    if _PG_RESERVED in text:
        return _REFUSED_RESERVED
    return f"refused for another reason: {text!r}"
# ===== end helpers =====


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:native",
      "net:private", "plane:data")
def run(ctx) -> None:
    """A max_connections set in a custom parameter group is enforced by the engine: the session past
    the budget and concurrent extra attempts are refused with RDS's reserved-slot FATAL, every
    admitted session keeps working, and closing one frees exactly one slot."""
    rds = ctx.client("rds")
    engine = "postgres"
    ver = _default_engine_version(rds, engine)
    version = ver["EngineVersion"]
    family = ver["DBParameterGroupFamily"]
    klass = _orderable_class(rds, engine, version)

    sg_id = _open_sg(ctx, 5432)

    pg_name = ctx.unique_name("sim2real-behav-pg-")
    rds.create_db_parameter_group(
        DBParameterGroupName=pg_name,
        DBParameterGroupFamily=family,
        Description="sim2real max_connections enforcement",
        Tags=_TAGS,
    )
    ctx.on_cleanup(lambda: _delete_parameter_group(rds, pg_name))
    # max_connections is a STATIC parameter, so pending-reboot is the only legal apply method and
    # the value takes effect at the instance's first boot below — no reboot cycle needed.
    rds.modify_db_parameter_group(
        DBParameterGroupName=pg_name,
        Parameters=[
            {"ParameterName": "max_connections", "ParameterValue": str(_MAX_CONNECTIONS),
             "ApplyMethod": "pending-reboot"},
            # `reserved_connections` (postgres 16+) is the only reservation knob this family lets
            # a customer set: measured against real AWS on the postgres18 family,
            # `superuser_reserved_connections` is IsModifiable=False and
            # `rds.superuser_reserved_connections` does not exist at all.
            {"ParameterName": "reserved_connections", "ParameterValue": "0",
             "ApplyMethod": "pending-reboot"},
        ],
    )
    stored = _user_parameter(rds, pg_name, "max_connections")
    assert stored is not None and stored.get("ParameterValue") == str(_MAX_CONNECTIONS), (
        f"the parameter group does not hold the cap that is about to be enforced: {stored!r}"
    )

    inst_id = ctx.unique_name("sim2real-behav-inst-")
    subnet_group = _network_db_subnet_group(ctx, rds)
    rds.create_db_instance(
        DBInstanceIdentifier=inst_id,
        Engine=engine,
        EngineVersion=version,
        DBInstanceClass=klass,
        AllocatedStorage=20,
        MasterUsername=_USER,
        MasterUserPassword=_PASS,
        DBName=_DB,
        DBParameterGroupName=pg_name,
        BackupRetentionPeriod=0,
        PubliclyAccessible=False,
        VpcSecurityGroupIds=[sg_id],
        DeletionProtection=False,
        Tags=_TAGS,
        DBSubnetGroupName=subnet_group,
    )
    ctx.on_cleanup(lambda: _delete_instance(rds, inst_id, wait_s=900))

    inst = _wait_instance_in_sync(rds, inst_id)
    addr = inst["Endpoint"]["Address"]
    port = inst["Endpoint"]["Port"]
    addr_dial, port_dial = ctx.endpoint_host(addr, int(port))

    probe = _pg_connect_with_retry(addr_dial, port_dial, _DB)
    opened: list = [probe]
    try:
        engine_max = _sql_rows(probe, "SELECT setting FROM pg_settings WHERE name = 'max_connections'")
        assert engine_max == [(str(_MAX_CONNECTIONS),)], (
            f"the ENGINE must report the capped max_connections, not the class default: "
            f"pg_settings says {engine_max!r} where the parameter group set "
            f"{_MAX_CONNECTIONS!r}"
        )

        # The SECOND parameter must have reached the engine too, and its value is what proves the
        # reservation the refusal below names is RDS's own `rds_reserved` one rather than this GUC.
        reserved = _sql_rows(
            probe, "SELECT setting FROM pg_settings WHERE name = 'reserved_connections'"
        )
        assert reserved == [("0",)], (
            f"the parameter group set reserved_connections=0, so the ENGINE must report 0; "
            f"pg_settings says {reserved!r}"
        )

        # --- Fill the pool until the engine refuses one. The count is measured, not predicted.
        refusal = None
        while len(opened) < _PROBE_LIMIT:
            try:
                opened.append(_pg_connect(addr_dial, port_dial, _DB))
            except AssertionError:
                raise
            except Exception as exc:  # noqa: BLE001 — this refusal IS the subject
                refusal = exc
                break
        assert refusal is not None, (
            f"the engine accepted {len(opened)} concurrent sessions and never refused one, even "
            f"though max_connections is capped at {_MAX_CONNECTIONS} — the cap is not enforced"
        )
        overflow_reason = _refusal_reason(refusal)
        assert overflow_reason == _REFUSED_RESERVED, (
            f"the session past the connection budget must be refused as {_REFUSED_RESERVED!r} — "
            f"RDS keeps slots for its rds_reserved role out of the "
            f"max_connections={_MAX_CONNECTIONS} the parameter group set, and the engine confirms "
            f"reserved_connections={reserved!r} — but the {len(opened) + 1}th session was "
            f"{overflow_reason}"
        )
        assert len(opened) <= _MAX_CONNECTIONS, (
            f"the engine let {len(opened)} sessions in before refusing, which is more than the "
            f"max_connections cap of {_MAX_CONNECTIONS}"
        )

        # --- (a, under contention) four MORE attempts at once must all get the same refusal.
        def _attempt(_):
            try:
                conn = _pg_connect(addr_dial, port_dial, _DB)
            except AssertionError:
                raise
            except Exception as exc:  # noqa: BLE001 — the refusal is the observation
                return _refusal_reason(exc)
            opened.append(conn)
            return "ACCEPTED"

        with ThreadPoolExecutor(max_workers=_OVERFLOW_WORKERS) as pool:
            concurrent_reasons = sorted(pool.map(_attempt, range(_OVERFLOW_WORKERS)))
        assert concurrent_reasons == [_REFUSED_RESERVED] * _OVERFLOW_WORKERS, (
            f"every one of {_OVERFLOW_WORKERS} connections attempted concurrently past the budget "
            f"must be refused as {_REFUSED_RESERVED!r}; got {concurrent_reasons!r}"
        )

        # --- (b) the effect is absent: the refusals did not disturb the sessions inside the cap.
        alive = [_sql_rows(c, "SELECT 1") for c in opened]
        assert alive == [[(1,)]] * len(opened), (
            f"a session inside the cap was disturbed by the refused connections: {alive!r}"
        )

        # --- (c) positive control: closing one session frees exactly one slot.
        opened.pop().close()
        reconnect = None
        deadline = time.monotonic() + 120
        last = None
        while reconnect is None:
            try:
                reconnect = _pg_connect(addr_dial, port_dial, _DB)
            except AssertionError:
                raise
            except Exception as exc:  # noqa: BLE001 — the freed slot is not instant, polled below
                last = exc
                assert time.monotonic() < deadline, (
                    f"closing a session did not free a slot: a fresh connection was still "
                    f"{_refusal_reason(last)} 120s later ({last!r})"
                )
                time.sleep(5)
        opened.append(reconnect)
        freed = _sql_rows(reconnect, "SELECT 1")
        assert freed == [(1,)], (
            f"the session admitted after a slot was freed cannot execute a statement: {freed!r}"
        )
    finally:
        for conn in opened:
            try:
                conn.close()
            except Exception:  # noqa: BLE001 — best-effort session teardown
                pass


def _network_db_subnet_group(ctx, client) -> str:
    """A DB subnet group over the run's shared network, deleted once nothing uses it."""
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


def _delete_when_released(delete, busy_codes, gone_codes, timeout_s=300.0, interval_s=2.0,
                          settled=None):
    """Delete, retrying while a resource that is being deleted still uses it; done on a gone code
    or once settled() holds after a busy code, other errors raise."""
    deadline = time.monotonic() + timeout_s
    while True:
        try:
            delete()
            return
        except ClientError as e:
            code = e.response["Error"]["Code"]
            if code in gone_codes:
                return
            if code not in busy_codes:
                raise
            if settled is not None and settled():
                return
            if time.monotonic() >= deadline:
                raise
        time.sleep(interval_s)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
