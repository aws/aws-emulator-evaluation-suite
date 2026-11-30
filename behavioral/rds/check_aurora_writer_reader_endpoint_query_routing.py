"""aurora-writer-reader-endpoint-query-routing."""

from __future__ import annotations

import secrets
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "aurora-writer-reader-endpoint-query-routing"
GROUP = 'cluster_lifecycle'
SERVICES = ['rds']

_DB = "simparitydb"
_USER = "sim2real"
_PASS = "S2r" + secrets.token_urlsafe(18)
_TABLE = "sim2real_dp_aurora"
_READ_ONLY_SQLSTATE = "25006"
_MANAGED_TAGS = [
    {"Key": "sim2real:managed", "Value": "true"},
    {"Key": "sim2real:prefix", "Value": "sim2real-behav"},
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


def _cluster(rds, cl_id):
    """DescribeDBClusters for one id, or None when it no longer exists."""
    try:
        return rds.describe_db_clusters(DBClusterIdentifier=cl_id)["DBClusters"][0]
    except ClientError as exc:
        if exc.response.get("Error", {}).get("Code") == "DBClusterNotFoundFault":
            return None
        raise


def _wait_instance_available(rds, inst_id, *, timeout_s=2100):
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
    """Delete an instance with no final snapshot, retried while its state refuses the delete;
    optionally wait until it is gone."""
    deadline = time.monotonic() + max(wait_s, 300)
    _delete_when_released(
        lambda: rds.delete_db_instance(DBInstanceIdentifier=inst_id, SkipFinalSnapshot=True),
        ("InvalidDBInstanceState",), ("DBInstanceNotFound",), timeout_s=300,
        settled=lambda: (_instance(rds, inst_id) or {}).get("DBInstanceStatus") in (None, "deleting"),
    )
    if wait_s:
        left = _poll(lambda: _instance(rds, inst_id), lambda i: i is None,
                     timeout_s=max(0.0, deadline - time.monotonic()), interval_s=2)
        if left is not None:
            raise RuntimeError(
                f"cluster member {inst_id} still exists {wait_s}s after DeleteDBInstance"
            )


def _delete_cluster(rds, cl_id, *, wait_s=300):
    """Cluster teardown with no final snapshot, retried while members drain."""
    deadline = time.monotonic() + wait_s
    while True:
        try:
            rds.delete_db_cluster(DBClusterIdentifier=cl_id, SkipFinalSnapshot=True)
            break
        except ClientError as exc:
            code = exc.response.get("Error", {}).get("Code")
            if code == "DBClusterNotFoundFault":
                return
            # InvalidDBClusterStateFault while members are still draining: retry.
            if code != "InvalidDBClusterStateFault" or time.monotonic() >= deadline:
                raise
            time.sleep(2)
    if wait_s:
        left = _poll(lambda: _cluster(rds, cl_id), lambda c: c is None,
                     timeout_s=max(0.0, deadline - time.monotonic()), interval_s=2)
        if left is not None:
            raise RuntimeError(f"cluster {cl_id} still exists {wait_s}s after DeleteDBCluster")


def _delete_sg(ec2, sg_id, *, timeout_s=300):
    """Delete a security group, retrying while a deleting cluster still holds it."""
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
    """A security group in the run's network admitting TCP *port* only from inside that network."""
    ec2 = ctx.client("ec2")
    vpcs = ec2.describe_vpcs(Filters=[{"Name": "vpc-id", "Values": [ctx.network().vpc_id]}]).get("Vpcs", [])
    if not vpcs:
        raise AssertionError(f"the run's shared network {ctx.network().vpc_id} is not visible")
    sg_id = ec2.create_security_group(
        GroupName=ctx.unique_name("sim2real-behav-sg-"),
        Description="sim2real Aurora data-plane connectivity",
        VpcId=vpcs[0]["VpcId"],
        TagSpecifications=[{"ResourceType": "security-group", "Tags": _MANAGED_TAGS}],
    )["GroupId"]
    ctx.on_cleanup(lambda: _delete_sg(ec2, sg_id))
    ec2.authorize_security_group_ingress(
        GroupId=sg_id,
        IpPermissions=[ctx.private_ingress(port)],
    )
    return sg_id


def _serverless_v2_version(rds):
    """A default aurora-postgresql version that supports Serverless v2, or raises."""
    try:
        versions = rds.describe_db_engine_versions(
            Engine="aurora-postgresql", DefaultOnly=True
        ).get("DBEngineVersions", [])
    except ClientError as exc:
        raise AssertionError(
            f"cannot enumerate aurora-postgresql engine versions: "
            f"{exc.response.get('Error', {}).get('Code')!r}"
        ) from exc
    if not versions:
        raise AssertionError("no aurora-postgresql engine version is orderable in this region")
    return versions[0]["EngineVersion"]


def _sql_connect(host, port, dbname):
    """Open a real postgres connection; a missing psycopg raises ImportError."""
    import psycopg
    conn = psycopg.connect(
        host=host, port=int(port), user=_USER, password=_PASS,
        dbname=dbname, connect_timeout=30,
        cursor_factory=psycopg.ClientCursor,
    )
    conn.autocommit = True
    return conn


def _sql_connect_with_retry(host, port, dbname, *, budget_s=420):
    """_sql_connect with retry: a just-available endpoint refuses connections briefly."""
    deadline = time.monotonic() + budget_s
    last = None
    while True:
        try:
            return _sql_connect(host, port, dbname)
        except ImportError:
            raise
        except Exception as exc:  # noqa: BLE001 — endpoint/SG warm-up, retried below
            last = exc
            if time.monotonic() >= deadline:
                raise AssertionError(
                    f"could not open a SQL connection to Aurora at {host}:{port} "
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
        return list(cur.fetchall())
    finally:
        cur.close()


def _sql_error(conn, statement):
    """Execute a statement expected to fail; return the driver exception, or None."""
    cur = conn.cursor()
    try:
        cur.execute(statement)
    except Exception as exc:  # noqa: BLE001 — the driver's own error type is what we inspect
        return exc
    finally:
        cur.close()
    return None
# ===== end helpers =====


@tags("axis:happy-path", "cap:c2", "cap:c4", "concern:data-plane", "concern:negative-classes",
      "dp:native", "net:private", "plane:data")
def run(ctx) -> None:
    """An Aurora cluster's Endpoint and ReaderEndpoint are different hostnames: the writer
    accepts writes, the reader serves the writer's row from a replica in recovery and refuses
    an INSERT with SQLSTATE 25006, so read scaling cannot silently hit the writer."""
    rds = ctx.client("rds")
    version = _serverless_v2_version(rds)

    sg_id = _open_sg(ctx, 5432)
    cl_id = ctx.unique_name("sim2real-behav-clus-")
    subnet_group = _network_db_subnet_group(ctx, rds)
    rds.create_db_cluster(
        DBClusterIdentifier=cl_id,
        Engine="aurora-postgresql",
        EngineVersion=version,
        MasterUsername=_USER,
        MasterUserPassword=_PASS,
        DatabaseName=_DB,
        ServerlessV2ScalingConfiguration={"MinCapacity": 0.5, "MaxCapacity": 4.0},
        BackupRetentionPeriod=1,
        VpcSecurityGroupIds=[sg_id],
        DeletionProtection=False,
        Tags=_MANAGED_TAGS,
        DBSubnetGroupName=subnet_group,
    )
    # Registered FIRST -> torn down LAST, after both members are gone.
    ctx.on_cleanup(lambda: _delete_cluster(rds, cl_id))

    writer_id = ctx.unique_name("sim2real-behav-wrtr-")
    rds.create_db_instance(
        DBInstanceIdentifier=writer_id,
        DBClusterIdentifier=cl_id,
        Engine="aurora-postgresql",
        DBInstanceClass="db.serverless",
        PubliclyAccessible=False,
        Tags=_MANAGED_TAGS,
    )
    ctx.on_cleanup(lambda: _delete_instance(rds, writer_id, wait_s=600))

    reader_id = ctx.unique_name("sim2real-behav-rdr-")
    rds.create_db_instance(
        DBInstanceIdentifier=reader_id,
        DBClusterIdentifier=cl_id,
        Engine="aurora-postgresql",
        DBInstanceClass="db.serverless",
        PubliclyAccessible=False,
        # Highest number = last to be promoted, so this member stays the reader.
        PromotionTier=15,
        Tags=_MANAGED_TAGS,
    )
    # Registered LAST -> torn down FIRST, before the writer and the cluster.
    ctx.on_cleanup(lambda: _delete_instance(rds, reader_id))

    _wait_instance_available(rds, writer_id)
    _wait_instance_available(rds, reader_id)
    cluster = _poll(
        lambda: _cluster(rds, cl_id),
        lambda c: c is not None and c.get("Status") == "available" and c.get("ReaderEndpoint"),
        timeout_s=1800,
    )
    assert cluster is not None, f"cluster {cl_id} disappeared while provisioning"
    assert cluster["Status"] == "available", (
        f"cluster {cl_id} did not reach 'available'; status {cluster['Status']!r}"
    )

    # --- (1) Two distinct endpoints, and exactly one writer member.
    writer_ep = cluster.get("Endpoint")
    reader_ep = cluster.get("ReaderEndpoint")
    assert writer_ep, "an available Aurora cluster must expose a writer Endpoint"
    assert reader_ep, (
        "an Aurora cluster with a reader member must expose ReaderEndpoint; the field is "
        f"{reader_ep!r}"
    )
    assert writer_ep != reader_ep, (
        "Endpoint and ReaderEndpoint must be different hostnames — every read-scaling client "
        f"relies on the split; both are {writer_ep!r}"
    )
    members = {m["DBInstanceIdentifier"]: m for m in cluster.get("DBClusterMembers", [])}
    assert set(members) == {writer_id, reader_id}, (
        f"the cluster must list both members; got {sorted(members)}"
    )
    writers = [i for i, m in members.items() if m.get("IsClusterWriter")]
    assert writers == [writer_id], (
        "exactly one member must be IsClusterWriter and it must be the first-created member; "
        f"writers={writers!r}"
    )
    assert members[reader_id].get("IsClusterWriter") is False, (
        "the PromotionTier=15 member must be a reader, not a second writer"
    )
    port = cluster.get("Port") or 5432
    writer_ep_dial, writer_port_dial = ctx.endpoint_host(writer_ep, int(port))
    reader_ep_dial, reader_port_dial = ctx.endpoint_host(reader_ep, int(port))

    # --- (2) Write through the writer endpoint.
    conn = _sql_connect_with_retry(writer_ep_dial, writer_port_dial, _DB)
    try:
        assert _sql_rows(conn, "SELECT pg_is_in_recovery()")[0][0] is False, (
            "the cluster's Endpoint must route to the writer, but that node reports "
            "pg_is_in_recovery() = true"
        )
        _sql_rows(conn, f"CREATE TABLE {_TABLE} (id INT PRIMARY KEY, val TEXT NOT NULL)")
        _sql_rows(conn, f"INSERT INTO {_TABLE} (id, val) VALUES (1, 'writer-endpoint')")
        got = [tuple(r) for r in _sql_rows(conn, f"SELECT val FROM {_TABLE}")]
        assert got == [("writer-endpoint",)], (
            f"the row just written through the writer endpoint must read back on that same "
            f"endpoint; got {got!r}"
        )
    finally:
        conn.close()

    # --- (3) Read it back through the reader endpoint, and (4) prove it is read-only.
    #
    # The ReaderEndpoint's DNS can keep resolving to the writer for minutes after the replica
    # is available, and the node is chosen once per connection, so each attempt reconnects.
    def _connect_reader_replica(*, timeout_s=900, interval_s=20):
        deadline = time.monotonic() + timeout_s
        last = None
        while True:
            candidate = _sql_connect_with_retry(reader_ep_dial, reader_port_dial, _DB)
            try:
                last = _sql_rows(candidate, "SELECT pg_is_in_recovery()")[0][0]
            except Exception:
                candidate.close()
                raise
            if last is True:
                return candidate
            candidate.close()
            if time.monotonic() >= deadline:
                raise AssertionError(
                    f"ReaderEndpoint must route to a read-only replica whose engine reports "
                    f"pg_is_in_recovery() = true; every one of the fresh connections opened to "
                    f"{reader_ep} over {timeout_s}s landed on a node reporting {last!r} -- the "
                    f"reader endpoint is pointing at the writer even though {reader_id} is an "
                    f"available non-writer cluster member"
                )
            time.sleep(interval_s)

    conn = _connect_reader_replica()
    try:
        in_recovery = _sql_rows(conn, "SELECT pg_is_in_recovery()")[0][0]
        assert in_recovery is True, (
            "ReaderEndpoint must route to a read-only replica whose engine reports "
            f"pg_is_in_recovery() = true; it reports {in_recovery!r} -- the reader endpoint is "
            "pointing at the writer"
        )
        rows = _poll(
            lambda: [tuple(r) for r in _sql_rows(conn, f"SELECT id, val FROM {_TABLE} ORDER BY id")],
            lambda r: r == [(1, "writer-endpoint")],
            timeout_s=600,
            interval_s=15,
        )
        assert rows == [(1, "writer-endpoint")], (
            "a row committed on the writer must be visible through the reader endpoint (Aurora "
            f"members share one storage volume); the reader returns {rows!r}"
        )
        exc = _sql_error(conn, f"INSERT INTO {_TABLE} (id, val) VALUES (2, 'reader-endpoint')")
        assert exc is not None, (
            "INSERT through the Aurora ReaderEndpoint was ACCEPTED; the reader endpoint must "
            "route to a read-only node"
        )
        sqlstate = getattr(exc, "sqlstate", None)
        assert sqlstate == _READ_ONLY_SQLSTATE, (
            f"the reader must refuse the write with SQLSTATE {_READ_ONLY_SQLSTATE} "
            f"(read_only_sql_transaction); got {sqlstate!r} ({exc!r})"
        )
    finally:
        conn.close()

    # The refused write must not exist on the writer either.
    conn = _sql_connect_with_retry(writer_ep_dial, writer_port_dial, _DB)
    try:
        count = int(_sql_rows(conn, f"SELECT count(*) FROM {_TABLE}")[0][0])
        assert count == 1, (
            f"the write refused by the reader endpoint must not have landed; the cluster holds "
            f"{count} rows"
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
