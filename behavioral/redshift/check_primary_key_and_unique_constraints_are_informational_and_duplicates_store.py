"""primary-key-and-unique-constraints-are-informational-and-duplicates-store."""
from __future__ import annotations

import secrets
import time

import psycopg
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "primary-key-and-unique-constraints-are-informational-and-duplicates-store"
GROUP = "sql-data-plane"
SERVICES = ["redshift"]

SQL_PORT = 5439
DB = "warehouse"
OWNER = "ownerdba"
SECRET = "Pk4" + secrets.token_hex(10)
TAG = [{"Key": "sim2real", "Value": "informational-constraints"}]
TABLE = "orders"


def _code(exc: ClientError) -> str:
    return exc.response["Error"]["Code"]


def _await(read, done, *, limit_s: float, what: str):
    """Re-read until ``done`` holds; raises with the last value when ``limit_s`` passes."""
    stop = time.monotonic() + limit_s
    pause = 1.0
    while True:
        seen = read()
        if done(seen):
            return seen
        if time.monotonic() > stop:
            raise AssertionError(f"gave up after {limit_s}s waiting for {what}; last saw {seen!r}")
        time.sleep(pause)
        pause = min(pause * 2, 20.0)


def _status(rs, ident):
    try:
        return rs.describe_clusters(ClusterIdentifier=ident)["Clusters"][0]["ClusterStatus"]
    except ClientError as exc:
        if _code(exc) == "ClusterNotFound":
            return None
        raise


def _drop_cluster(rs, ident):
    """Delete the cluster without a final snapshot and wait until it no longer describes."""
    try:
        rs.delete_cluster(ClusterIdentifier=ident, SkipFinalClusterSnapshot=True)
    except ClientError as exc:
        if _code(exc) != "ClusterNotFound":
            raise
    _await(lambda: _status(rs, ident), lambda s: s is None, limit_s=1200,
           what=f"cluster {ident} to be gone")


def _drop_subnet_group(rs, name):
    try:
        rs.delete_cluster_subnet_group(ClusterSubnetGroupName=name)
    except ClientError as exc:
        if _code(exc) != "ClusterSubnetGroupNotFoundFault":
            raise


def _drop_group(ec2, group_id):
    """Delete the security group, waiting out the interfaces the deleted cluster releases late."""
    pause = 2.0
    for attempt in range(10):
        try:
            ec2.delete_security_group(GroupId=group_id)
            return
        except ClientError as exc:
            if _code(exc) == "InvalidGroup.NotFound":
                return
            if _code(exc) != "DependencyViolation" or attempt == 9:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 60.0)


def _single_node_type(rs):
    """The smallest single-node type this Region orders, read from the orderable catalogue."""
    offered = set()
    for page in rs.get_paginator("describe_orderable_cluster_options").paginate():
        for opt in page["OrderableClusterOptions"]:
            if opt.get("ClusterType") == "single-node":
                offered.add(opt["NodeType"])
    for wanted in ("ra3.large", "ra3.xlplus", "dc2.large"):
        if wanted in offered:
            return wanted
    raise AssertionError(f"no small single-node type is orderable here; offered {sorted(offered)!r}")


def _warehouse(ctx, rs, ec2):
    """A private single-node cluster reachable only from the runner; returns (host, port)."""
    name = ctx.unique_name("sim2real-rs-pk-").lower()
    net = ctx.network()
    group_id = ec2.create_security_group(
        GroupName=name, VpcId=net.vpc_id, Description="sim2real informational constraint SQL access",
        TagSpecifications=[{"ResourceType": "security-group", "Tags": TAG}])["GroupId"]
    ctx.on_cleanup(lambda g=group_id: _drop_group(ec2, g))
    ec2.authorize_security_group_ingress(GroupId=group_id,
                                         IpPermissions=[ctx.private_ingress(SQL_PORT)])

    rs.create_cluster_subnet_group(ClusterSubnetGroupName=name, Description="sim2real informational constraints",
                                   SubnetIds=net.private_subnet_ids, Tags=TAG)
    ctx.on_cleanup(lambda n=name: _drop_subnet_group(rs, n))

    rs.create_cluster(
        ClusterIdentifier=name, ClusterType="single-node", NodeType=_single_node_type(rs),
        DBName=DB, MasterUsername=OWNER, MasterUserPassword=SECRET, Port=SQL_PORT,
        ClusterSubnetGroupName=name, VpcSecurityGroupIds=[group_id], PubliclyAccessible=False,
        AutomatedSnapshotRetentionPeriod=1, Tags=TAG)
    ctx.on_cleanup(lambda n=name: _drop_cluster(rs, n))

    final = _await(lambda: _status(rs, name),
                   lambda s: s in ("available", "incompatible-network", "insufficient-capacity"),
                   limit_s=1500, what=f"cluster {name} to finish creating")
    assert final == "available", f"cluster ended creation as {final!r}, expected 'available'"
    endpoint = rs.describe_clusters(ClusterIdentifier=name)["Clusters"][0]["Endpoint"]
    return ctx.endpoint_host(endpoint["Address"], int(endpoint["Port"]))


def _session(host, port):
    """A PostgreSQL-protocol session, retried while the new listener starts accepting."""
    stop = time.monotonic() + 300
    while True:
        try:
            conn = psycopg.connect(host=host, port=port, dbname=DB, user=OWNER, password=SECRET,
                                   sslmode="require", connect_timeout=15,
                                   cursor_factory=psycopg.ClientCursor)
            conn.autocommit = True
            return conn
        except psycopg.OperationalError as exc:
            if time.monotonic() > stop:
                raise AssertionError(f"no SQL session on {host}:{port} within 300s: {exc!r}") from exc
            time.sleep(2)


def _query(conn, sql, params=None):
    with conn.cursor() as cur:
        cur.execute(sql, params)
        return [tuple(r) for r in cur.fetchall()] if cur.description else []


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:native", "net:private",
      "plane:data")
def run(ctx) -> None:
    """PRIMARY KEY and UNIQUE are informational: rows repeating both keys are stored and read back,
    while the declared constraints stay in the catalog and NOT NULL is still enforced.

    Reference: https://docs.aws.amazon.com/redshift/latest/dg/t_Defining_constraints.html
    """
    rs = ctx.client("redshift")
    ec2 = ctx.client("ec2")
    host, port = _warehouse(ctx, rs, ec2)
    conn = _session(host, port)
    ctx.on_cleanup(conn.close)

    _query(conn, f"CREATE TABLE {TABLE} (order_id INT NOT NULL PRIMARY KEY, "
                 f"ref VARCHAR(16) UNIQUE, note VARCHAR(16))")
    declared = _query(conn, "SELECT constraint_type FROM information_schema.table_constraints "
                            "WHERE table_name = %s ORDER BY constraint_type", (TABLE,))
    assert declared == [("PRIMARY KEY",), ("UNIQUE",)], (
        f"both declared constraints must be recorded in the catalog; found {declared!r}"
    )

    insert = f"INSERT INTO {TABLE} (order_id, ref, note) VALUES (%s, %s, %s)"
    _query(conn, insert, (7, "R-1", "first"))
    # Same primary key and same unique value: accepted, because neither is enforced.
    _query(conn, insert, (7, "R-1", "second"))
    _query(conn, f"INSERT INTO {TABLE} (order_id, ref, note) SELECT order_id, ref, 'third' "
                 f"FROM {TABLE} WHERE note = 'first'")

    rows = _query(conn, f"SELECT order_id, ref, note FROM {TABLE} ORDER BY note")
    assert rows == [(7, "R-1", "first"), (7, "R-1", "second"), (7, "R-1", "third")], (
        f"three rows sharing one primary key and one unique value must all be stored; got {rows!r}"
    )
    grouped = _query(conn, f"SELECT order_id, COUNT(*) FROM {TABLE} GROUP BY order_id")
    assert grouped == [(7, 3)], f"the duplicated key must count 3 rows; GROUP BY gave {grouped!r}"

    # NOT NULL, unlike the key constraints, is enforced on the same column.
    try:
        _query(conn, insert, (None, "R-2", "null key"))
    except psycopg.Error as exc:
        refused = exc.sqlstate
    else:
        raise AssertionError("a NULL primary-key value was stored; NOT NULL must be enforced")
    assert refused == "XX000", f"a NULL into the NOT NULL key must fail with XX000, got {refused!r}"
    total = _query(conn, f"SELECT COUNT(*) FROM {TABLE}")
    assert total == [(3,)], f"the refused NULL-key row must not be stored; table count is {total!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
