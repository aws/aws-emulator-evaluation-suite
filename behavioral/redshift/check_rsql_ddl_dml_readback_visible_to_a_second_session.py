"""rsql-ddl-dml-readback-visible-to-a-second-session."""

from __future__ import annotations

import decimal
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

# ===== helpers =====

_THROTTLE = (
    "Throttling",
    "ThrottlingException",
    "RequestLimitExceeded",
    "TooManyRequestsException",
    "SlowDown",
)

_NOT_FOUND_CLUSTER = ("ClusterNotFound", "ClusterNotFoundFault")
# A delete refused while the cluster or its network interfaces are still being released.
_IN_USE = ("InvalidClusterState", "InvalidClusterSubnetGroupStateFault", "DependencyViolation")

#: Marks a native data-plane failure: without it, a cluster whose control plane exists but with
#: nothing listening on 5439 surfaces as psycopg's own "Connection refused" and reads as an
#: environment error.
DATAPLANE_MARKER = "DATAPLANE_UNIMPLEMENTED"

ADMIN_USERNAME = "adminuser"
#: Not a credential: minted per run, used only by this check, and destroyed with the cluster.
ADMIN_PASSWORD = "Sim2RealPw0rd" + uuid.uuid4().hex[:8].upper()
DB_NAME = "devdb"
REDSHIFT_PORT = 5439

#: An ra3.large single-node cluster reports `available` ~96 s after
#: create_cluster, but does not accept TCP on 5439 for ~150 s after that. The budget covers the
#: gap; spending it is what makes a later failure the target's data plane rather than warm-up.
CONNECT_BUDGET_S = 600


def _code_of(exc):
    if isinstance(exc, ClientError):
        return exc.response["Error"]["Code"]
    return f"EXC:{type(exc).__name__}"


def _retrying(fn, attempts=6, delay_s=5.0):
    """Call *fn*, retrying only on API throttling (a rate limit is infrastructure noise
    under parallel runs, not a behavioral observation)."""
    last = None
    for attempt in range(attempts):
        try:
            return fn()
        except ClientError as exc:
            if _code_of(exc) not in _THROTTLE:
                raise
            last = exc
            time.sleep(delay_s * (attempt + 1))
    raise last


def _wait_until(probe, done, timeout_s, interval_s=15, what="condition"):
    deadline = time.time() + timeout_s
    while True:
        observed = probe()
        if done(observed):
            return observed
        if time.time() >= deadline:
            raise AssertionError(
                f"timed out after {timeout_s}s waiting for {what}; last observed={observed!r}"
            )
        time.sleep(interval_s)


#: A fixed single-node type rather than a DescribeOrderableClusterOptions lookup: the node-type
#: catalog is not this check's claim.
NODE_TYPE = "ra3.large"


def _delete_retrying(fn, what, timeout_s=600, interval_s=2):
    """Bounded teardown for a delete blocked by a live dependency: Redshift releases a cluster's
    VPC interfaces after `delete_cluster` returns, so the subnet group and security group refuse
    deletion for a while. Only that in-use refusal is retried; anything else raises."""
    deadline = time.time() + timeout_s
    while True:
        try:
            fn()
            return True
        except ClientError as exc:
            code = _code_of(exc)
            if "NotFound" in code or "NotFoundFault" in code:
                return True
            if code not in _IN_USE:
                raise
            if time.time() >= deadline:
                raise RuntimeError(f"could not delete {what} within {timeout_s}s: {exc!r}") from exc
        time.sleep(interval_s)


def _private_network(ctx, ec2):
    """-> (subnet ids, security group id): the run network's private subnets and a group in its VPC
    that admits only the in-VPC runner on the cluster port."""
    tags = [{"Key": "sim2real", "Value": "redshift-native-sql"}]
    sg_id = ec2.create_security_group(
        GroupName=ctx.unique_name("sim2real-rsql-sg-"),
        Description="sim2real redshift native SQL data plane",
        VpcId=ctx.network().vpc_id,
        TagSpecifications=[{"ResourceType": "security-group", "Tags": tags}])["GroupId"]
    ctx.on_cleanup(lambda: _delete_retrying(
        lambda: _delete_net(ec2, "delete_security_group", GroupId=sg_id), f"security group {sg_id}"))
    ec2.authorize_security_group_ingress(GroupId=sg_id, IpPermissions=[ctx.private_ingress(REDSHIFT_PORT)])
    return ctx.network().private_subnet_ids, sg_id


def _cluster_status(rs, cluster_id):
    try:
        resp = _retrying(lambda: rs.describe_clusters(ClusterIdentifier=cluster_id))
    except ClientError as exc:
        if _code_of(exc) in _NOT_FOUND_CLUSTER:
            return None
        raise
    clusters = resp.get("Clusters", [])
    return clusters[0]["ClusterStatus"] if clusters else None


def _provision_cluster(ctx, rs, ec2):
    """Create a single-node, private, encrypted cluster. -> (endpoint, cluster).

    Everything it needs is created here; nothing pre-existing is read. Returns only once the
    endpoint is live, so a caller that cannot then speak SQL has found a data-plane defect.
    """
    node_type = NODE_TYPE
    subnet_ids, sg_id = _private_network(ctx, ec2)

    subnet_group = ctx.unique_name("sim2real-rsql-csg-")
    rs.create_cluster_subnet_group(
        ClusterSubnetGroupName=subnet_group,
        Description="sim2real redshift native SQL data plane",
        SubnetIds=subnet_ids,
        Tags=[{"Key": "sim2real", "Value": "redshift-native-sql"}])
    ctx.on_cleanup(lambda: _delete_retrying(
        lambda: rs.delete_cluster_subnet_group(ClusterSubnetGroupName=subnet_group),
        f"cluster subnet group {subnet_group}"))

    cluster_id = ctx.unique_name("sim2real-rsql-")
    rs.create_cluster(
        ClusterIdentifier=cluster_id,
        NodeType=node_type,
        MasterUsername=ADMIN_USERNAME,
        MasterUserPassword=ADMIN_PASSWORD,
        ClusterType="single-node",
        DBName=DB_NAME,
        PubliclyAccessible=False,
        # Encrypted at rest, as a customer would configure it.
        Encrypted=True,
        # RA3 node types refuse retention 0, so use the 1-day minimum.
        AutomatedSnapshotRetentionPeriod=1,
        ClusterSubnetGroupName=subnet_group,
        VpcSecurityGroupIds=[sg_id],
        Tags=[{"Key": "sim2real", "Value": "redshift-native-sql"}])
    ctx.on_cleanup(lambda: _delete_retrying(
        lambda: rs.delete_cluster(ClusterIdentifier=cluster_id, SkipFinalClusterSnapshot=True),
        f"cluster {cluster_id}", timeout_s=300))

    terminal = {"available", "incompatible-network", "incompatible-parameters",
                "incompatible-hsm", "insufficient-capacity", "hardware-failure", None}
    status = _wait_until(lambda: _cluster_status(rs, cluster_id),
                         lambda s: s in terminal, timeout_s=1200,
                         what=f"cluster {cluster_id} to reach a terminal state")
    assert status == "available", (
        f"cluster {cluster_id} ({node_type}) reached terminal state {status!r}, "
        f"expected 'available'"
    )

    cluster = _retrying(
        lambda: rs.describe_clusters(ClusterIdentifier=cluster_id))["Clusters"][0]
    endpoint = cluster.get("Endpoint") or {}
    assert endpoint.get("Address"), (
        f"cluster {cluster_id} reports 'available' with no endpoint address: {endpoint!r}"
    )
    # The check connects to the port the endpoint publishes; AWS's default is 5439.
    port = endpoint.get("Port")
    assert isinstance(port, int) and 0 < port < 65536, (
        f"expected the cluster endpoint to publish an integer port, got {port!r}"
    )
    return endpoint, cluster


def _connect(ctx, endpoint, *, budget_s=CONNECT_BUDGET_S):
    """Open a real PostgreSQL-wire session to the cluster endpoint with psycopg.

    Redshift speaks the PostgreSQL wire protocol, so this leaves the signed AWS API entirely:
    a third-party driver, a TCP socket and SQL. A failure here after the budget is spent is the
    data plane not being there, which is the fidelity defect this check exists to catch -- hence
    the marker rather than letting psycopg's own "Connection refused" read as an
    environment error.
    """
    import psycopg

    # The published host and port, reached on the target (ctx.endpoint_host), never dialed raw.
    host, port = ctx.endpoint_host(endpoint["Address"], int(endpoint["Port"]))
    deadline = time.time() + budget_s
    last = None
    while True:
        try:
            return psycopg.connect(
                host=host, port=port,
                user=ADMIN_USERNAME, password=ADMIN_PASSWORD,
                dbname=DB_NAME, connect_timeout=15,
                cursor_factory=psycopg.ClientCursor)
        except Exception as exc:  # noqa: BLE001 -- endpoint warm-up; classified after the budget
            last = exc
            if time.time() >= deadline:
                raise AssertionError(
                    f"{DATAPLANE_MARKER}: no SQL session to redshift "
                    f"{endpoint['Address']}:{endpoint['Port']} within {budget_s}s "
                    f"after the cluster reported 'available': {last!r}"
                ) from last
            time.sleep(2)


def _require_driver():
    """Import the native client before the first create, so a missing driver fails before a cluster
    is billed; its ImportError propagates as the runner's error, not a target mismatch."""
    import psycopg  # noqa: F401


def _rows(cur, sql, args=None):
    cur.execute(sql, args)
    return cur.fetchall()


def _one(cur, sql, args=None):
    got = _rows(cur, sql, args)
    assert len(got) == 1, f"expected exactly 1 row from {sql!r}, got {got!r}"
    return got[0]


def _sqlstate(fn):
    """Call *fn*; return the SQLSTATE the engine raised.

    Never returns a falsy sentinel on success: an engine that ACCEPTS input real AWS rejects is
    the strongest signal available, so it must not read as a code mismatch.
    """
    try:
        fn()
    except Exception as exc:  # noqa: BLE001 -- probing the engine's error semantics
        code = getattr(exc, "sqlstate", None)
        return code if code else f"EXC:{type(exc).__name__}"
    return "ACCEPTED-NO-ERROR"


def _sql_error(fn):
    """Call *fn*, which the engine must refuse; return (SQLSTATE, message). Success raises."""
    try:
        fn()
    except Exception as exc:  # noqa: BLE001 -- probing the engine's error semantics
        return getattr(exc, "sqlstate", None) or f"EXC:{type(exc).__name__}", str(exc)
    raise AssertionError("expected the engine to refuse the statement, but it was ACCEPTED")


CHECK = "rsql-ddl-dml-readback-visible-to-a-second-session"
GROUP = 'native-sql'
SERVICES = ['redshift']


@tags(
    "axis:happy-path",
    "concern:data-plane",
    "concern:representation",
    "dp:native",
    "net:private",
    "plane:data",
    "cap:c1",
)
def run(ctx) -> None:
    """Over native SQL, rows written by CREATE TABLE + INSERT read back with their declared column
    types in the writing session and in a second session, and after DROP TABLE both sessions get
    SQLSTATE 42P01 for the table and the catalog no longer lists it."""
    _require_driver()
    rs = ctx.client("redshift")
    ec2 = ctx.client("ec2")

    endpoint, cluster = _provision_cluster(ctx, rs, ec2)
    assert cluster.get("DBName") == DB_NAME, (
        f"cluster reports DBName {cluster.get('DBName')!r}, expected {DB_NAME!r}"
    )
    conn = _connect(ctx, endpoint)
    try:
        conn.autocommit = True
        cur = conn.cursor()

        # The session is live and speaking SQL before anything is asserted about semantics.
        assert _one(cur, "SELECT 1")[0] == 1, "the SQL session did not answer SELECT 1 with 1"
        engine = _one(cur, "SELECT version()")[0]
        assert "Redshift" in engine, (
            f"endpoint answered SQL but does not identify as Redshift: {engine!r}"
        )

        # Unique per run: two concurrent runs in one account share a cluster with nobody, but
        # the name is derived the same way everywhere so a re-run cannot collide either.
        table = "rsql_rt_" + uuid.uuid4().hex[:10]
        cur.execute(
            f"CREATE TABLE {table} ("
            f"  id INT NOT NULL,"
            f"  label VARCHAR(64),"
            f"  amount DECIMAL(9,2)"
            f")"
        )

        # DDL took effect in the cluster's own catalog, with the declared types.
        declared = {
            c: (t, notnull) for c, t, notnull in _rows(
                cur,
                'SELECT "column", type, "notnull" FROM pg_table_def WHERE tablename = %s',
                (table,),
            )
        }
        assert declared == {
            "amount": ("numeric(9,2)", False),
            "id": ("integer", True),
            "label": ("character varying(64)", False),
        }, f"pg_table_def does not reflect the DDL as declared: {declared!r}"

        cur.execute(
            f"INSERT INTO {table} (id, label, amount) VALUES "
            f"(1, 'one', 1.50),"
            f"(2, 'two', 2.25),"
            f"(3, 'three', 30.00)"
        )

        # Scale is part of the claim: DECIMAL(9,2) must come back as an exact 1.50, not 1.5
        # and not a float. That is representation fidelity a rounded value would hide.
        expected = [
            (1, "one", decimal.Decimal("1.50")),
            (2, "two", decimal.Decimal("2.25")),
            (3, "three", decimal.Decimal("30.00")),
        ]
        got = _rows(cur, f"SELECT id, label, amount FROM {table} ORDER BY id")
        assert got == expected, (
            f"read-back in the writing session diverged; expected {expected!r}, got {got!r}"
        )

        # The read-back that matters: a SECOND session, its own TCP connection and its own
        # transaction, sees the committed rows identically.
        other = _connect(ctx, endpoint, budget_s=120)
        try:
            ocur = other.cursor()
            got2 = _rows(ocur, f"SELECT id, label, amount FROM {table} ORDER BY id")
            assert got2 == expected, (
                f"a second independent session does not see the committed rows; "
                f"expected {expected!r}, got {got2!r}"
            )
            # Scoped to this run's own table, so another run cannot make the count wrong.
            assert _one(ocur, f"SELECT COUNT(*) FROM {table}")[0] == 3, (
                "the second session disagrees on the committed row count"
            )
            # End the reader's transaction so it holds no lock on the table the DROP needs.
            other.rollback()

            # Delete the table, then prove it gone and unusable in both sessions.
            cur.execute(f"DROP TABLE {table}")
            code, message = _sql_error(lambda: cur.execute(f"SELECT id FROM {table}"))
            assert code == "42P01", f"expected SQLSTATE 42P01 selecting from the dropped table, got {code}"
            assert table in message, f"expected the error to name the dropped table, got {message!r}"
            left = _rows(cur, "SELECT \"column\" FROM pg_table_def WHERE tablename = %s", (table,))
            assert left == [], f"pg_table_def still describes the dropped table: {left!r}"
            code, message = _sql_error(
                lambda: cur.execute(f"INSERT INTO {table} (id, label, amount) VALUES (4, 'four', 4.00)")
            )
            assert code == "42P01", f"expected SQLSTATE 42P01 inserting into the dropped table, got {code}"
            assert table in message, f"expected the INSERT error to name the dropped table, got {message!r}"
            code, message = _sql_error(lambda: ocur.execute(f"SELECT id FROM {table}"))
            assert code == "42P01", (
                f"expected the second session to get SQLSTATE 42P01 for the dropped table, got {code}"
            )
            assert table in message, f"expected the second session's error to name the table, got {message!r}"
        finally:
            other.close()
    finally:
        conn.close()


# EC2 network teardown waits for AWS-managed ENIs to leave before it deletes: resources in the VPC
# delete ASYNCHRONOUSLY, so an immediate DeleteSubnet / DeleteSecurityGroup / DeleteVpc fails with
# DependencyViolation. Wait (bounded), retry inside one window shared by all of a check's network
# deletes, and finally raise naming the ENIs still attached. Teardown-only.
_NET_TEARDOWN_S = 630.0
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
