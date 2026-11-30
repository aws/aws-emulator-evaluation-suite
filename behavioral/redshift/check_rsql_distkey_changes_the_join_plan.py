"""rsql-distkey-changes-the-join-plan."""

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


CHECK = "rsql-distkey-changes-the-join-plan"
GROUP = 'native-sql'
SERVICES = ['redshift']


@tags("axis:happy-path", "concern:data-plane", "dp:native", "net:private", "plane:data", "cap:c1")
def run(ctx) -> None:
    """A DISTKEY+SORTKEY table shows its keys in pg_table_def/svv_table_info, and EXPLAIN plans a
    colocated join for the matching distkey and a broadcast for DISTSTYLE EVEN, with equal rows.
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
        conn.autocommit = True
        cur = conn.cursor()
        suffix = uuid.uuid4().hex[:10]
        fact = "rsql_fact_" + suffix
        dim_key = "rsql_dimkey_" + suffix
        dim_even = "rsql_dimeven_" + suffix
        nums = "rsql_nums_" + suffix

        cur.execute(
            f"CREATE TABLE {fact} (fid INT NOT NULL, dkey INT NOT NULL, amt DECIMAL(9,2)) "
            f"DISTSTYLE KEY DISTKEY(dkey) SORTKEY(fid)"
        )
        cur.execute(f"CREATE TABLE {dim_key} (dkey INT NOT NULL, label VARCHAR(32)) "
                    f"DISTSTYLE KEY DISTKEY(dkey)")
        cur.execute(f"CREATE TABLE {dim_even} (dkey INT NOT NULL, label VARCHAR(32)) "
                    f"DISTSTYLE EVEN")

        # A deterministic 1000-row fact table: a digit table cross-joined with itself three
        # times. Row COUNT is part of what makes the plan assertion meaningful, so it must not
        # depend on anything in the account -- deriving rows from a system table would make the
        # size vary run to run.
        cur.execute(f"CREATE TABLE {nums} (n INT NOT NULL)")
        cur.execute(f"INSERT INTO {nums} (n) VALUES (0),(1),(2),(3),(4),(5),(6),(7),(8),(9)")
        cur.execute(
            f"INSERT INTO {fact} (fid, dkey, amt) "
            f"SELECT a.n * 100 + b.n * 10 + c.n, (a.n * 100 + b.n * 10 + c.n) % 8, "
            f"       (a.n * 100 + b.n * 10 + c.n) * 1.00 "
            f"FROM {nums} a, {nums} b, {nums} c"
        )
        assert _one(cur, f"SELECT COUNT(*) FROM {fact}")[0] == 1000, (
            "the deterministic fact-table load did not produce exactly 1000 rows"
        )
        for dim in (dim_key, dim_even):
            cur.execute(f"INSERT INTO {dim} (dkey, label) "
                        f"SELECT DISTINCT dkey, 'lbl' FROM {fact}")
            assert _one(cur, f"SELECT COUNT(*) FROM {dim}")[0] == 8, (
                f"{dim} should hold exactly the 8 distinct dkeys of the fact table"
            )

        # 1. The keys are materialised in the cluster's own catalog, per column.
        cols = {c: (dk, sk) for c, dk, sk in _rows(
            cur,
            'SELECT "column", distkey, sortkey FROM pg_table_def WHERE tablename = %s',
            (fact,),
        )}
        assert cols == {"fid": (False, 1), "dkey": (True, 0), "amt": (False, 0)}, (
            f"pg_table_def does not report DISTKEY(dkey) + SORTKEY(fid) for {fact}: {cols!r}"
        )
        styles = dict(_rows(
            cur,
            'SELECT "table", diststyle FROM svv_table_info WHERE "table" IN (%s, %s, %s)',
            (fact, dim_key, dim_even),
        ))
        assert styles == {fact: "KEY(dkey)", dim_key: "KEY(dkey)", dim_even: "EVEN"}, (
            f"svv_table_info does not report the declared distribution styles: {styles!r}"
        )

        # 2. The plan changes. Same join, same predicate, same row counts -- the only
        #    difference between the two statements is the inner table's distribution style.
        plan_colocated = "\n".join(r[0] for r in _rows(
            cur,
            f"EXPLAIN SELECT f.fid, d.label FROM {fact} f "
            f"JOIN {dim_key} d ON f.dkey = d.dkey"))
        plan_broadcast = "\n".join(r[0] for r in _rows(
            cur,
            f"EXPLAIN SELECT f.fid, d.label FROM {fact} f "
            f"JOIN {dim_even} d ON f.dkey = d.dkey"))

        assert "DS_DIST_NONE" in plan_colocated, (
            f"joining two tables distributed on the join column should plan a colocated "
            f"DS_DIST_NONE join; EXPLAIN said:\n{plan_colocated}"
        )
        assert "DS_BCAST_INNER" not in plan_colocated, (
            f"the colocated join plan redistributes anyway:\n{plan_colocated}"
        )
        assert "DS_BCAST_INNER" in plan_broadcast, (
            f"joining against a DISTSTYLE EVEN table should plan a DS_BCAST_INNER "
            f"broadcast; EXPLAIN said:\n{plan_broadcast}"
        )
        assert "DS_DIST_NONE" not in plan_broadcast, (
            f"the DISTSTYLE EVEN join was planned as colocated, so the declared "
            f"distribution key is not affecting the plan:\n{plan_broadcast}"
        )

        # 3. And the plans are two routes to the same answer -- the physical design changed
        #    execution, not results.
        rows_colocated = _rows(
            cur,
            f"SELECT f.fid, d.label FROM {fact} f JOIN {dim_key} d ON f.dkey = d.dkey "
            f"ORDER BY f.fid LIMIT 5")
        rows_broadcast = _rows(
            cur,
            f"SELECT f.fid, d.label FROM {fact} f JOIN {dim_even} d ON f.dkey = d.dkey "
            f"ORDER BY f.fid LIMIT 5")
        assert rows_colocated == [(0, "lbl"), (1, "lbl"), (2, "lbl"), (3, "lbl"), (4, "lbl")], (
            f"the colocated join returned unexpected rows: {rows_colocated!r}"
        )
        assert rows_colocated == rows_broadcast, (
            f"the two distribution styles disagree on the join result: "
            f"{rows_colocated!r} vs {rows_broadcast!r}"
        )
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
