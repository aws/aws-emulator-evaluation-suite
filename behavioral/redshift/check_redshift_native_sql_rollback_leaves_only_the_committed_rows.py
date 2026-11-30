"""redshift-native-sql-rollback-leaves-only-the-committed-rows."""

from __future__ import annotations

import secrets
import time

import psycopg
from botocore.exceptions import ClientError

from behavioral_harness import tags

# ===== helpers =====

# Marks a data-plane failure: without it, a cluster whose control plane exists but with nothing
# listening on 5439 surfaces as a plain "Connection refused" and reads as an environment error.
DATAPLANE_MARKER = "DATAPLANE_UNIMPLEMENTED"

_THROTTLE = (
    "Throttling",
    "ThrottlingException",
    "RequestLimitExceeded",
    "TooManyRequestsException",
    "SlowDown",
)
_GONE = (
    "ClusterNotFound",
    "ClusterNotFoundFault",
    "ClusterSubnetGroupNotFoundFault",
    "InvalidGroup.NotFound",
    "InvalidVpcID.NotFound",
    "InvalidSubnetID.NotFound",
    "InvalidRoute.NotFound",
    "InvalidInternetGatewayID.NotFound",
    "Gateway.NotAttached",
)
# A delete refused while the cluster or its network interfaces are still being released.
_IN_USE = ("InvalidClusterState", "InvalidClusterSubnetGroupStateFault", "DependencyViolation")

# Redshift speaks the PostgreSQL wire protocol on 5439. The admin credential is a literal
# because the check creates, uses and destroys the cluster within its own run: nothing outside
# this file can reach it, and deriving it would make the connection argument unreadable.
MASTER_USERNAME = "adminuser"
MASTER_PASSWORD = "S2r" + secrets.token_hex(12)
DB_NAME = "devdb"
PORT = 5439
# Cheapest single-node types first; the orderable catalogue is read from the account, never pinned.
NODE_TYPE_PREFERENCE = ("ra3.large", "ra3.xlplus", "rg.large", "dc2.large")


def _code_of(exc):
    if isinstance(exc, ClientError):
        return exc.response["Error"]["Code"]
    return f"EXC:{type(exc).__name__}"


def _retrying(fn, attempts=6, delay_s=5.0):
    """Call *fn*, retrying only on API throttling (a rate limit is infrastructure noise, not a
    behavioral observation)."""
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


def _wait_until(probe, done, timeout_s, interval_s, what):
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


def _node_type(rs):
    """Cheapest orderable single-node type in THIS region, paginated and read from the account."""
    available, marker = [], None
    while True:
        kwargs = {"MaxRecords": 100}
        if marker:
            kwargs["Marker"] = marker
        resp = _retrying(lambda kw=dict(kwargs): rs.describe_orderable_cluster_options(**kw))
        for opt in resp.get("OrderableClusterOptions", []):
            if opt.get("ClusterType") != "single-node":
                continue
            nt = opt.get("NodeType")
            if nt and nt not in available:
                available.append(nt)
        marker = resp.get("Marker")
        if not marker:
            break
    assert available, "no orderable single-node cluster options in this region"
    for pref in NODE_TYPE_PREFERENCE:
        if pref in available:
            return pref
    return sorted(available)[0]


def _cluster_status(rs, cluster_id):
    try:
        clusters = _retrying(
            lambda: rs.describe_clusters(ClusterIdentifier=cluster_id))["Clusters"]
    except ClientError as exc:
        if _code_of(exc) in _GONE:
            return None
        raise
    return clusters[0]["ClusterStatus"] if clusters else None


def _bounded_delete(fn, what, timeout_s=900, interval_s=2):
    """Issue *fn* until it succeeds or the resource is gone. A VPC child cannot go while the
    cluster's ENI holds it, so only that in-use refusal is retried; anything else raises."""
    deadline = time.time() + timeout_s
    while True:
        try:
            fn()
            return True
        except ClientError as exc:
            if _code_of(exc) in _GONE:
                return True
            if _code_of(exc) not in _IN_USE:
                raise
            if time.time() >= deadline:
                raise RuntimeError(
                    f"  could not delete {what} within {timeout_s}s: {exc!r}") from exc
        time.sleep(interval_s)


def _reap_cluster(rs, cluster_id):
    """Delete the cluster AND wait for it to disappear. The wait is load-bearing: every VPC child
    registered before the cluster is deleted after it by LIFO, and none of them can go while the
    cluster's network interface still exists."""
    _bounded_delete(
        lambda: rs.delete_cluster(ClusterIdentifier=cluster_id, SkipFinalClusterSnapshot=True),
        f"cluster {cluster_id}", timeout_s=300,
    )
    try:
        _wait_until(lambda: _cluster_status(rs, cluster_id), lambda s: s is None,
                    900, 20, f"cluster {cluster_id} to disappear")
    except AssertionError as exc:
        raise RuntimeError(f"  {exc}") from exc


def _private_estate(ctx, ec2, rs, name):
    """A security group admitting only the in-VPC runner and a cluster subnet group over the run's
    shared network's private subnets, each teardown registered as it is made."""
    def _tags(kind):
        return [{"ResourceType": kind, "Tags": [
            {"Key": "Name", "Value": name},
            {"Key": "sim2real", "Value": "redshift-native-sql"},
        ]}]

    sg = ec2.create_security_group(
        GroupName=name, VpcId=ctx.network().vpc_id,
        Description="sim2real redshift native SQL data plane",
        TagSpecifications=_tags("security-group"))["GroupId"]
    ctx.on_cleanup(lambda: _bounded_delete(
        lambda: _delete_net(ec2, "delete_security_group", GroupId=sg), f"security group {sg}"))
    ec2.authorize_security_group_ingress(GroupId=sg, IpPermissions=[ctx.private_ingress(PORT)])

    _retrying(lambda: rs.create_cluster_subnet_group(
        ClusterSubnetGroupName=name, Description="sim2real redshift native SQL",
        SubnetIds=ctx.network().private_subnet_ids,
        Tags=[{"Key": "sim2real", "Value": "redshift-native-sql"}]))
    ctx.on_cleanup(lambda: _bounded_delete(
        lambda: rs.delete_cluster_subnet_group(ClusterSubnetGroupName=name),
        f"cluster subnet group {name}"))
    return sg, name


def _available_cluster(ctx, rs, cluster_id, sg, subnet_group, **extra):
    """Create a private single-node cluster and return its endpoint dict."""
    node_type = _node_type(rs)
    _retrying(lambda: rs.create_cluster(
        ClusterIdentifier=cluster_id, NodeType=node_type,
        MasterUsername=MASTER_USERNAME, MasterUserPassword=MASTER_PASSWORD,
        ClusterType="single-node", DBName=DB_NAME,
        ClusterSubnetGroupName=subnet_group, VpcSecurityGroupIds=[sg],
        PubliclyAccessible=False,
        # Encryption at rest with no KmsKeyId uses the AWS-managed key.
        Encrypted=True,
        # RA3 node types refuse retention 0, so use the 1-day minimum.
        AutomatedSnapshotRetentionPeriod=1,
        Tags=[{"Key": "sim2real", "Value": "redshift-native-sql"}], **extra))
    ctx.on_cleanup(lambda: _reap_cluster(rs, cluster_id))

    terminal = {"available", "incompatible-network", "incompatible-parameters",
                "incompatible-hsm", "insufficient-capacity", "hardware-failure", None}
    status = _wait_until(lambda: _cluster_status(rs, cluster_id), lambda s: s in terminal,
                         1200, 20, f"cluster {cluster_id} to reach a terminal state")
    assert status == "available", (
        f"cluster {cluster_id} reached terminal state {status!r}, expected 'available'"
    )
    cluster = _retrying(
        lambda: rs.describe_clusters(ClusterIdentifier=cluster_id))["Clusters"][0]
    endpoint = cluster.get("Endpoint") or {}
    assert endpoint.get("Address"), (
        f"{DATAPLANE_MARKER}: cluster {cluster_id} reports ClusterStatus 'available' with no "
        f"endpoint address; describe_clusters returned Endpoint={endpoint!r}"
    )
    return endpoint


def _connect(ctx, endpoint, budget_s=300, interval_s=10):
    """Open a real PostgreSQL-protocol connection, retrying while the listener warms up.

    Having spent the budget, this is the target's data plane failing, not our environment — hence
    the marker.
    """
    host, port = ctx.endpoint_host(endpoint["Address"], int(endpoint["Port"]))
    deadline = time.time() + budget_s
    last = None
    while True:
        try:
            return psycopg.connect(host=host, port=port, user=MASTER_USERNAME,
                                    password=MASTER_PASSWORD, dbname=DB_NAME,
                                    connect_timeout=15,
                                    cursor_factory=psycopg.ClientCursor)
        except Exception as exc:  # noqa: BLE001 — connection warm-up, retry then fail loudly
            last = exc
            if time.time() >= deadline:
                raise AssertionError(
                    f"{DATAPLANE_MARKER}: no PostgreSQL-protocol connection to redshift "
                    f"{host}:{port} within {budget_s}s: {last!r}"
                ) from last
            time.sleep(interval_s)


def _rows(conn, statement, args=None):
    """Execute one statement; return its rows ([] when it produces no result set)."""
    cur = conn.cursor()
    try:
        cur.execute(statement, args)
        if cur.description is None:
            return []
        return [tuple(r) for r in cur.fetchall()]
    finally:
        cur.close()


# ===== end helpers =====

TABLE = "sim2real_native_txn"

CHECK = "redshift-native-sql-rollback-leaves-only-the-committed-rows"
GROUP = 'sql-data-plane'
SERVICES = ['redshift']


@tags("axis:happy-path", "cap:c3", "cap:c4", "concern:data-plane", "dp:native", "net:private", "plane:data")
def run(ctx) -> None:
    """Over native SQL on 5439, DDL and DML round-trip, an uncommitted row is visible only in its
    own transaction, and after ROLLBACK both that session and a second one see only committed rows.
    """
    rs = ctx.client("redshift")
    ec2 = ctx.client("ec2")

    name = ctx.unique_name("sim2real-rs-txn-")
    sg, subnet_group = _private_estate(ctx, ec2, rs, name)
    endpoint = _available_cluster(ctx, rs, name, sg, subnet_group)

    conn = _connect(ctx, endpoint)
    ctx.on_cleanup(conn.close)
    conn.autocommit = True

    # --- (1) DDL lands, and the engine's own catalogue reflects it.
    _rows(conn, f"CREATE TABLE {TABLE} (id INT NOT NULL, val VARCHAR(32) NOT NULL)")
    columns = _rows(
        conn,
        "SELECT column_name, data_type, is_nullable, character_maximum_length "
        "FROM information_schema.columns WHERE table_name = %s ORDER BY ordinal_position",
        (TABLE,),
    )
    assert columns == [("id", "integer", "NO", None),
                       ("val", "character varying", "NO", 32)], (
        f"the DDL did not materialise in the engine's catalogue; information_schema.columns "
        f"for {TABLE!r} reported {columns!r}"
    )

    # --- (2) DML round-trips: the rows come back with their values, in key order.
    _rows(conn, f"INSERT INTO {TABLE} (id, val) VALUES (1, 'alpha'), (2, 'beta')")
    committed = _rows(conn, f"SELECT id, val FROM {TABLE} ORDER BY id")
    assert committed == [(1, "alpha"), (2, "beta")], (
        f"the committed INSERT did not read back; SELECT returned {committed!r}"
    )

    # --- (3) Inside its own transaction the uncommitted row IS visible.
    _rows(conn, "BEGIN")
    _rows(conn, f"INSERT INTO {TABLE} (id, val) VALUES (3, 'gamma')")
    inside = _rows(conn, f"SELECT id, val FROM {TABLE} ORDER BY id")
    assert inside == [(1, "alpha"), (2, "beta"), (3, "gamma")], (
        f"the uncommitted row must be visible to the session that inserted it; the session "
        f"read {inside!r}"
    )

    # --- (4) ROLLBACK leaves no trace of it.
    _rows(conn, "ROLLBACK")
    after = _rows(conn, f"SELECT id, val FROM {TABLE} ORDER BY id")
    assert after == [(1, "alpha"), (2, "beta")], (
        f"ROLLBACK must leave only the committed rows; the table now holds {after!r}"
    )
    orphan = _rows(conn, f"SELECT count(*) FROM {TABLE} WHERE id = 3")
    assert orphan == [(0,)], (
        f"the rolled-back row must be absent, not merely invisible to an ORDER BY; "
        f"count(*) WHERE id = 3 returned {orphan!r}"
    )

    # --- (5) A second, independent session sees exactly the committed rows.
    other = _connect(ctx, endpoint, budget_s=120)
    ctx.on_cleanup(other.close)
    other.autocommit = True
    seen = _rows(other, f"SELECT id, val FROM {TABLE} ORDER BY id")
    assert seen == [(1, "alpha"), (2, "beta")], (
        f"a second connection to the same cluster must see the committed rows and only those; "
        f"it read {seen!r}"
    )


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
