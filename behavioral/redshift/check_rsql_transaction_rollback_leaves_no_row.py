"""rsql-transaction-rollback-leaves-no-row."""

from __future__ import annotations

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


def _orderable_single_node(rs):
    """-> {node_type: sorted AZ names} for single-node clusters, paginated.

    Derived, never hardcoded: which node types a region offers varies, and a pinned type that is
    not orderable fails for a reason that has nothing to do with fidelity. The AZ list picks the
    cluster's subnets: a subnet in an AZ that does not offer the type cannot host the cluster.
    """
    avail = {}
    marker = None
    while True:
        kwargs = {"MaxRecords": 100}
        if marker:
            kwargs["Marker"] = marker
        resp = _retrying(lambda k=dict(kwargs): rs.describe_orderable_cluster_options(**k))
        for opt in resp.get("OrderableClusterOptions", []):
            if opt.get("ClusterType") != "single-node":
                continue
            nt = opt.get("NodeType")
            if not nt:
                continue
            avail.setdefault(nt, set()).update(
                z["Name"] for z in opt.get("AvailabilityZones", []) if z.get("Name")
            )
        marker = resp.get("Marker")
        if not marker:
            break
    return {nt: sorted(zs) for nt, zs in avail.items() if zs}


#: Cheapest first. The list is a PREFERENCE, not a requirement: whatever this region actually
#: offers wins, because the check must pass in a region where none of these are orderable.
NODE_TYPE_PREFERENCE = ("dc2.large", "ra3.large", "ra3.xlplus", "rg.large")


def _pick_node_type(rs):
    """-> (node_type, [az, ...]) for a single-node cluster in THIS region."""
    avail = _orderable_single_node(rs)
    assert avail, "no orderable single-node cluster options in this region"
    for nt in NODE_TYPE_PREFERENCE:
        if nt in avail:
            return nt, avail[nt]
    nt = sorted(avail)[0]
    return nt, avail[nt]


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


def _private_network(ctx, ec2, azs):
    """-> (subnet ids, security group id): the run network's private subnets in *azs* and a group
    in its VPC that admits only the in-VPC runner on the cluster port."""
    net = ctx.network()
    subnet_ids = [net.private_subnets[az] for az in sorted(net.private_subnets) if az in azs]
    assert subnet_ids, f"no private subnet in an availability zone offering the node type: {azs!r}"
    tags = [{"Key": "sim2real", "Value": "redshift-native-sql"}]
    sg_id = ec2.create_security_group(
        GroupName=ctx.unique_name("sim2real-rsql-sg-"),
        Description="sim2real redshift native SQL data plane",
        VpcId=ctx.network().vpc_id,
        TagSpecifications=[{"ResourceType": "security-group", "Tags": tags}])["GroupId"]
    ctx.on_cleanup(lambda: _delete_retrying(
        lambda: _delete_net(ec2, "delete_security_group", GroupId=sg_id), f"security group {sg_id}"))
    ec2.authorize_security_group_ingress(GroupId=sg_id, IpPermissions=[ctx.private_ingress(REDSHIFT_PORT)])
    return subnet_ids, sg_id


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
    node_type, azs = _pick_node_type(rs)
    subnet_ids, sg_id = _private_network(ctx, ec2, azs)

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
    return endpoint, cluster


def _connect(endpoint, *, budget_s=CONNECT_BUDGET_S):
    """Open a real PostgreSQL-wire session to the cluster endpoint with psycopg.

    Redshift speaks the PostgreSQL wire protocol, so this leaves the signed AWS API entirely:
    a third-party driver, a TCP socket and SQL. A failure here after the budget is spent is the
    data plane not being there, which is the fidelity defect this check exists to catch -- hence
    the marker rather than letting psycopg's own "Connection refused" read as an
    environment error.
    """
    import psycopg

    deadline = time.time() + budget_s
    last = None
    while True:
        try:
            return psycopg.connect(
                host=endpoint["Address"], port=int(endpoint["Port"]),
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


CHECK = "rsql-transaction-rollback-leaves-no-row"
GROUP = 'native-sql'
SERVICES = ['redshift']


@tags("axis:happy-path", "concern:data-plane", "dp:native", "net:private", "plane:data", "cap:c1")
def run(ctx) -> None:
    """Over psycopg, BEGIN + INSERT + ROLLBACK leaves no row, a concurrent session never saw it, a
    previously committed row is untouched, and DDL inside the rolled-back transaction is discarded.
    """
    _require_driver()
    rs = ctx.client("redshift")
    ec2 = ctx.client("ec2")

    endpoint, cluster = _provision_cluster(ctx, rs, ec2)
    address, port = ctx.endpoint_host(endpoint["Address"], int(endpoint["Port"]))
    endpoint = {**endpoint, "Address": address, "Port": port}
    assert cluster.get("DBName") == DB_NAME, (
        f"cluster reports DBName {cluster.get('DBName')!r}, expected {DB_NAME!r}"
    )
    conn = _connect(endpoint)
    try:
        table = "rsql_tx_" + uuid.uuid4().hex[:10]
        ddl_table = "rsql_txddl_" + uuid.uuid4().hex[:10]

        conn.autocommit = True
        cur = conn.cursor()
        cur.execute(f"CREATE TABLE {table} (id INT NOT NULL, note VARCHAR(32))")
        cur.execute(f"INSERT INTO {table} (id, note) VALUES (1, 'committed')")
        assert _rows(cur, f"SELECT id, note FROM {table} ORDER BY id") == [(1, "committed")], (
            "the committed baseline row is not there before the transaction starts"
        )

        # A second, independent session: the observer of what the transaction does and does
        # not expose.
        other = _connect(endpoint, budget_s=120)
        try:
            ocur = other.cursor()
            assert _rows(ocur, f"SELECT id FROM {table} ORDER BY id") == [(1,)], (
                "the observing session does not see the committed baseline row"
            )
            # Close the observer's transaction BEFORE the writer starts, so its next read takes
            # a fresh snapshot. Without this the "cannot see the uncommitted row" assertion
            # below would be satisfied by the observer's own stale snapshot and would prove
            # nothing about what the writer exposed.
            other.commit()

            conn.autocommit = False
            cur.execute(f"INSERT INTO {table} (id, note) VALUES (2, 'rolled-back')")
            cur.execute(f"CREATE TABLE {ddl_table} (id INT)")

            # Inside the transaction the writer sees its own uncommitted work.
            assert _rows(cur, f"SELECT id FROM {table} ORDER BY id") == [(1,), (2,)], (
                "the writing session does not see its own uncommitted insert"
            )
            # And the observer sees none of it.
            assert _rows(ocur, f"SELECT id FROM {table} ORDER BY id") == [(1,)], (
                "a concurrent session can see the UNCOMMITTED row -- read-committed "
                "isolation is not being honoured"
            )
            other.commit()

            conn.rollback()

            # The effect is absent, by identity rather than by count.
            assert _rows(cur, f"SELECT id, note FROM {table} WHERE id = 2") == [], (
                "the rolled-back row is still present to the session that rolled it back"
            )
            assert _rows(cur, f"SELECT id FROM {table} ORDER BY id") == [(1,)], (
                "rollback did not restore the table to its committed contents"
            )
            conn.commit()
            assert _rows(ocur, f"SELECT id FROM {table} ORDER BY id") == [(1,)], (
                "the observing session sees a row that was rolled back"
            )
            other.commit()

            # Redshift rolls DDL back with the transaction too, so the table never existed.
            state = _sqlstate(lambda: cur.execute(f"SELECT COUNT(*) FROM {ddl_table}"))
            assert state == "42P01", (
                f"a CREATE TABLE inside the rolled-back transaction survived it: selecting "
                f"from {ddl_table} gave SQLSTATE {state!r}, expected '42P01' "
                f"(undefined_table)"
            )
            conn.rollback()

            # Positive control, after the failure: the session still works and the committed
            # row is still readable, so the assertions above are about the transaction and not
            # about a broken connection.
            assert _one(cur, f"SELECT note FROM {table} WHERE id = 1")[0] == "committed", (
                "the committed row is unreadable after the rollback"
            )
            conn.commit()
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
