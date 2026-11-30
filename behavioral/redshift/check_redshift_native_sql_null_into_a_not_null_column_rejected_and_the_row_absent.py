"""redshift-native-sql-null-into-a-not-null-column-rejected-and-the-row-absent."""

from __future__ import annotations

import secrets
import time

import re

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

# Redshift speaks the PostgreSQL wire protocol on 5439. The admin user name is a literal and the
# password is generated per run: the check creates, uses and destroys the cluster within its own run.
ADMIN_USERNAME = "adminuser"
ADMIN_PASSWORD = "S2r" + secrets.token_hex(12)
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
            {"Key": "sim2real", "Value": "redshift-native-sql-reject"},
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
        Tags=[{"Key": "sim2real", "Value": "redshift-native-sql-reject"}]))
    ctx.on_cleanup(lambda: _bounded_delete(
        lambda: rs.delete_cluster_subnet_group(ClusterSubnetGroupName=name),
        f"cluster subnet group {name}"))
    return sg, name


def _available_cluster(ctx, rs, cluster_id, sg, subnet_group, **extra):
    """Create a private single-node cluster and return its endpoint dict."""
    node_type = _node_type(rs)
    _retrying(lambda: rs.create_cluster(
        ClusterIdentifier=cluster_id, NodeType=node_type,
        MasterUsername=ADMIN_USERNAME, MasterUserPassword=ADMIN_PASSWORD,
        ClusterType="single-node", DBName=DB_NAME,
        ClusterSubnetGroupName=subnet_group, VpcSecurityGroupIds=[sg],
        PubliclyAccessible=False,
        # Encryption at rest with no KmsKeyId uses the AWS-managed key.
        Encrypted=True,
        # RA3 node types refuse retention 0, so use the 1-day minimum.
        AutomatedSnapshotRetentionPeriod=1,
        Tags=[{"Key": "sim2real", "Value": "redshift-native-sql-reject"}], **extra))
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
            return psycopg.connect(host=host, port=port, user=ADMIN_USERNAME,
                                    password=ADMIN_PASSWORD, dbname=DB_NAME,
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

def _refused(conn, statement, args=None):
    """The SQLSTATE and message the engine raised for *statement*, as exact strings.

    Raises when the statement unexpectedly SUCCEEDS: an emulator accepting input real Redshift
    refuses is the strongest signal available, and returning a falsy sentinel here would turn
    it into an error-code mismatch that reads like a naming difference.
    """
    try:
        _rows(conn, statement, args)
    except psycopg.Error as exc:
        conn.rollback()
        return exc.sqlstate, str(exc)
    raise AssertionError(
        f"the engine ACCEPTED a statement real Redshift refuses: {statement!r} args={args!r}"
    )


def _internal_code(message):
    """Redshift's own numeric error code out of the DETAIL block, parsed rather than sliced.

    SQLSTATE XX000 is generic internal_error, so it alone would be satisfied by ANY internal
    failure. The numeric code is what identifies this specific refusal.
    """
    found = re.search(r"^\s*code:\s*(\d+)\s*$", message, re.MULTILINE)
    return found.group(1) if found else None


TABLE = "sim2real_native_notnull"

CHECK = "redshift-native-sql-null-into-a-not-null-column-rejected-and-the-row-absent"
GROUP = 'sql-data-plane'
SERVICES = ['redshift']


@tags("axis:rejection", "cap:c3", "cap:c4", "concern:data-plane", "concern:negative-classes",
      "dp:native", "net:private", "plane:data")
def run(ctx) -> None:
    """A NULL into a NOT NULL column over native SQL is refused with SQLSTATE XX000 and Redshift
    code 8007 (not PostgreSQL's 23502), the row never lands, and the session stays usable.
    """
    rs = ctx.client("redshift")
    ec2 = ctx.client("ec2")

    name = ctx.unique_name("sim2real-rs-nn-")
    sg, subnet_group = _private_estate(ctx, ec2, rs, name)
    endpoint = _available_cluster(ctx, rs, name, sg, subnet_group)

    conn = _connect(ctx, endpoint)
    ctx.on_cleanup(conn.close)
    conn.autocommit = True

    # --- Full setup, and a POSITIVE CONTROL before the break: the table accepts a good row.
    _rows(conn, f"CREATE TABLE {TABLE} (id INT NOT NULL, val VARCHAR(32) NOT NULL)")
    _rows(conn, f"INSERT INTO {TABLE} (id, val) VALUES (1, 'control')")
    control = _rows(conn, f"SELECT id, val FROM {TABLE} ORDER BY id")
    assert control == [(1, "control")], (
        f"the positive control write must land before anything is broken; the table holds "
        f"{control!r}"
    )

    # --- Break exactly ONE thing: val is NULL. Nothing else about the statement changes.
    code, message = _refused(conn, f"INSERT INTO {TABLE} (id, val) VALUES (2, NULL)")
    assert code == "XX000", (
        f"a NULL into a NOT NULL column must be refused with SQLSTATE 'XX000'; real Redshift "
        f"does NOT use the PostgreSQL 23502 its lineage implies. The engine raised {code!r}: "
        f"{message!r}"
    )
    assert _internal_code(message) == "8007", (
        f"the refusal must carry Redshift's own numeric error code 8007 in its DETAIL block; "
        f"XX000 alone is generic internal_error and would be satisfied by any internal failure. "
        f"Parsed {_internal_code(message)!r} out of {message!r}"
    )
    assert "val" in message.splitlines()[0], (
        f"the refusal must name the offending column so a caller can act on it; the first line "
        f"of the ErrorResponse was {message.splitlines()[0]!r}"
    )

    # The same break bound as a parameter, not written as a literal, is refused identically —
    # the constraint is enforced by the engine, not by the statement's text.
    bound_code, bound_message = _refused(
        conn, f"INSERT INTO {TABLE} (id, val) VALUES (%s, %s)", (3, None))
    assert bound_code == "XX000", (
        f"a bound NULL parameter must be refused with the same SQLSTATE as a literal NULL; got "
        f"{bound_code!r}: {bound_message!r}"
    )

    # --- The EFFECT IS ABSENT: neither refused row exists, and the control row is untouched.
    after = _rows(conn, f"SELECT id, val FROM {TABLE} ORDER BY id")
    assert after == [(1, "control")], (
        f"a refused INSERT must leave no row behind; the table now holds {after!r}"
    )
    refused_ids = _rows(conn, f"SELECT count(*) FROM {TABLE} WHERE id IN (2, 3)")
    assert refused_ids == [(0,)], (
        f"the refused rows must be absent by key, not merely absent from an ordered read; "
        f"count(*) WHERE id IN (2, 3) returned {refused_ids!r}"
    )

    # --- POSITIVE CONTROL after the refusal: the engine and the session are still usable, so the
    # rejection was specific to the constraint and not a broken connection.
    _rows(conn, f"INSERT INTO {TABLE} (id, val) VALUES (4, 'control2')")
    final = _rows(conn, f"SELECT id, val FROM {TABLE} ORDER BY id")
    assert final == [(1, "control"), (4, "control2")], (
        f"a good write after the refusal must still succeed, proving the refusal was the "
        f"constraint and not a dead session; the table holds {final!r}"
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
