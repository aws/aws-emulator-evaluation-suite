"""iam-db-auth-token-connects-and-maps-to-the-granted-role."""

from __future__ import annotations

import secrets
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "iam-db-auth-token-connects-and-maps-to-the-granted-role"
GROUP = 'iam-authentication'
SERVICES = ['rds']

_DB = "simparitydb"
_USER = "sim2real"
_PASS = "S2r" + secrets.token_urlsafe(18)
_IAM_ROLE = "iamuser"
_TAGS = [
    {"Key": "sim2real:managed", "Value": "true"},
    {"Key": "sim2real:prefix", "Value": "sim2real-behav"},
    {"Key": "sim2real", "Value": "iam-db-auth-token"},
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


def _pg_connect(host, port, dbname, *, user, password, sslmode=None):
    """Open a real postgres connection; a missing psycopg raises ImportError, a runner fault."""
    import psycopg
    kw = {}
    if sslmode:
        kw["sslmode"] = sslmode
    conn = psycopg.connect(
        host=host, port=int(port), user=user, password=password,
        dbname=dbname, connect_timeout=30, **kw,
        cursor_factory=psycopg.ClientCursor,
    )
    conn.autocommit = True
    return conn


def _pg_connect_with_retry(host, port, dbname, *, user, password, sslmode=None, budget_s=420):
    """_pg_connect with retry: a just-available endpoint refuses connections briefly. A
    connection that never succeeds is an AssertionError, never a skip."""
    deadline = time.monotonic() + budget_s
    last = None
    while True:
        try:
            return _pg_connect(host, port, dbname, user=user, password=password, sslmode=sslmode)
        except ImportError:
            raise
        except Exception as exc:  # noqa: BLE001 — endpoint/SG warm-up, retried below
            last = exc
            if time.monotonic() >= deadline:
                raise AssertionError(
                    f"could not open a SQL connection to postgres at {host}:{port} as {user!r} "
                    f"within {budget_s}s: {last!r}"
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


@tags("axis:happy-path", "cap:c7", "concern:data-plane", "dp:native", "net:private", "plane:data")
def run(ctx) -> None:
    """A GenerateDBAuthToken token authenticates a TLS postgres session as the rds_iam-granted role
    and `SELECT current_user` reports exactly that role, so the engine maps the token to the role
    it names rather than accepting any password."""
    rds = ctx.client("rds")
    engine = "postgres"
    version = _default_engine_version(rds, engine)["EngineVersion"]
    klass = _orderable_class(rds, engine, version)

    sg_id = _open_sg(ctx, 5432)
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
        BackupRetentionPeriod=0,
        PubliclyAccessible=False,
        VpcSecurityGroupIds=[sg_id],
        DeletionProtection=False,
        EnableIAMDatabaseAuthentication=True,
        Tags=_TAGS,
        DBSubnetGroupName=subnet_group,
    )
    ctx.on_cleanup(lambda: _delete_instance(rds, inst_id, wait_s=1200))

    inst = _wait_instance_available(rds, inst_id)
    addr = inst["Endpoint"]["Address"]
    port = inst["Endpoint"]["Port"]
    addr_dial, port_dial = ctx.endpoint_host(addr, int(port))
    assert inst["IAMDatabaseAuthenticationEnabled"] is True, (
        f"IAM database authentication is not enabled on the instance, so a token could not be "
        f"accepted for any reason: {inst['IAMDatabaseAuthenticationEnabled']!r}"
    )

    # --- Grant the engine-side half of IAM auth: a LOGIN role that is a member of rds_iam.
    admin_conn = _pg_connect_with_retry(addr_dial, port_dial, _DB, user=_USER, password=_PASS)
    try:
        _sql_rows(admin_conn, f"CREATE USER {_IAM_ROLE} WITH LOGIN")
        _sql_rows(admin_conn, f"GRANT rds_iam TO {_IAM_ROLE}")
        granted = _sql_rows(
            admin_conn,
            "SELECT r.rolname FROM pg_auth_members m "
            "JOIN pg_roles r ON r.oid = m.member "
            "JOIN pg_roles g ON g.oid = m.roleid "
            f"WHERE g.rolname = 'rds_iam' AND r.rolname = '{_IAM_ROLE}'",
        )
        assert granted == [(_IAM_ROLE,)], (
            f"the rds_iam grant did not take on the engine, so the token exchange below would "
            f"fail for a reason that is not about IAM auth: {granted!r}"
        )
    finally:
        admin_conn.close()

    # --- Mint a token and authenticate with it. Fresh token per attempt (see the docstring).
    token = rds.generate_db_auth_token(
        DBHostname=addr, Port=int(port), DBUsername=_IAM_ROLE, Region=ctx.region
    )
    assert token.startswith(f"{addr}:{port}/"), (
        f"the auth token must be scoped to the endpoint it was minted for; it begins "
        f"{token[:80]!r}"
    )
    assert f"DBUser={_IAM_ROLE}" in token, (
        f"the auth token must name the DB user it was minted for; it is {token[:160]!r}"
    )

    deadline = time.monotonic() + 420
    last = None
    conn = None
    while conn is None:
        fresh = rds.generate_db_auth_token(
            DBHostname=addr, Port=int(port), DBUsername=_IAM_ROLE, Region=ctx.region
        )
        try:
            conn = _pg_connect(addr_dial, port_dial, _DB, user=_IAM_ROLE, password=fresh, sslmode="require")
        except ImportError:
            raise
        except Exception as exc:  # noqa: BLE001 — rds-db:connect propagation, retried below
            last = exc
            if time.monotonic() >= deadline:
                raise AssertionError(
                    f"the IAM auth token was refused by the engine for {_IAM_ROLE!r} at "
                    f"{addr}:{port} throughout a 420s window of freshly-minted tokens: {last!r}"
                ) from last
            time.sleep(2)

    try:
        rows = _sql_rows(conn, "SELECT current_user")
        assert rows == [(_IAM_ROLE,)], (
            f"the IAM-token session authenticated as the wrong role: the token named "
            f"{_IAM_ROLE!r} but the engine reports current_user {rows!r}"
        )
        one = _sql_rows(conn, "SELECT 1")
        assert one == [(1,)], (
            f"the IAM-token session could not execute a statement: {one!r}"
        )
        ssl_used = _sql_rows(conn, "SELECT ssl FROM pg_stat_ssl WHERE pid = pg_backend_pid()")
        assert ssl_used == [(True,)], (
            f"IAM database authentication must run over TLS; the engine reports ssl {ssl_used!r} "
            f"for this backend"
        )
    finally:
        conn.close()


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
