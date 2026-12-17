"""varchar-width-counts-utf8-bytes-and-one-byte-over-rejected."""
from __future__ import annotations

import secrets
import time

import psycopg
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "varchar-width-counts-utf8-bytes-and-one-byte-over-rejected"
GROUP = "sql-data-plane"
SERVICES = ["redshift"]

SQL_PORT = 5439
DB = "warehouse"
OWNER = "ownerdba"
SECRET = "Vb7" + secrets.token_hex(10)
TAG = [{"Key": "sim2real", "Value": "varchar-byte-width"}]
WIDTH = 12
EURO = "€"  # three bytes in UTF-8
TABLE = "widths"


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
    name = ctx.unique_name("sim2real-rs-vw-").lower()
    net = ctx.network()
    group_id = ec2.create_security_group(
        GroupName=name, VpcId=net.vpc_id, Description="sim2real varchar width SQL access",
        TagSpecifications=[{"ResourceType": "security-group", "Tags": TAG}])["GroupId"]
    ctx.on_cleanup(lambda g=group_id: _drop_group(ec2, g))
    ec2.authorize_security_group_ingress(GroupId=group_id,
                                         IpPermissions=[ctx.private_ingress(SQL_PORT)])

    rs.create_cluster_subnet_group(ClusterSubnetGroupName=name, Description="sim2real varchar width",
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


def _sql_refusal(conn, sql, params):
    """(SQLSTATE, primary message) of the refused statement; raises if the engine accepts it."""
    try:
        _query(conn, sql, params)
    except psycopg.Error as exc:
        return exc.sqlstate, exc.diag.message_primary
    raise AssertionError(f"the engine accepted {sql!r} with {params!r}; it must refuse it")


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes",
      "dp:native", "net:private", "plane:data")
def run(ctx) -> None:
    """VARCHAR(n) bounds a value's UTF-8 bytes, not its characters: n bytes of any width store,
    and one byte more is refused whether it is one more ASCII letter or five 3-byte characters.

    Reference: https://docs.aws.amazon.com/redshift/latest/dg/r_Character_types.html
    """
    rs = ctx.client("redshift")
    ec2 = ctx.client("ec2")
    host, port = _warehouse(ctx, rs, ec2)
    conn = _session(host, port)
    ctx.on_cleanup(conn.close)

    _query(conn, f"CREATE TABLE {TABLE} (id INT NOT NULL, s VARCHAR({WIDTH}))")
    insert = f"INSERT INTO {TABLE} (id, s) VALUES (%s, %s)"

    # At the limit: twelve 1-byte characters, and four 3-byte characters (also twelve bytes).
    _query(conn, insert, (1, "a" * WIDTH))
    _query(conn, insert, (2, EURO * (WIDTH // 3)))
    stored = _query(conn, f"SELECT id, s, LEN(s), OCTET_LENGTH(s) FROM {TABLE} ORDER BY id")
    assert stored == [(1, "a" * WIDTH, WIDTH, WIDTH), (2, EURO * 4, 4, WIDTH)], (
        f"both values at exactly {WIDTH} bytes must store intact; read back {stored!r}"
    )

    # One byte over, as one more ASCII letter.
    got = _sql_refusal(conn, insert, (3, "a" * (WIDTH + 1)))
    expected = ("22001", f"value too long for type character varying({WIDTH})")
    assert got == expected, f"13 ASCII bytes into VARCHAR(12): expected {expected!r}, got {got!r}"

    # Five characters fit any character-counted VARCHAR(12), but they are fifteen bytes.
    got = _sql_refusal(conn, insert, (4, EURO * 5))
    assert got == expected, (
        f"five 3-byte characters (15 bytes) into VARCHAR(12): expected {expected!r}, got {got!r}"
    )

    absent = _query(conn, f"SELECT COUNT(*) FROM {TABLE} WHERE id IN (3, 4)")
    assert absent == [(0,)], f"no refused row may be stored; count of ids 3 and 4 is {absent!r}"

    # The session still writes after the refusals: three 3-byte characters plus three letters.
    _query(conn, insert, (5, EURO * 3 + "abc"))
    final = _query(conn, f"SELECT id, OCTET_LENGTH(s) FROM {TABLE} ORDER BY id")
    assert final == [(1, WIDTH), (2, WIDTH), (5, WIDTH)], (
        f"the table must hold exactly the three in-bound rows; it holds {final!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
