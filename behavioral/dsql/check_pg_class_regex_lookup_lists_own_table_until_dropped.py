"""pg-class-regex-lookup-lists-own-table-until-dropped."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags
from fidelity_tests_runner import RequiredToolMissing

CHECK = "pg-class-regex-lookup-lists-own-table-until-dropped"
GROUP = "native-sql-catalog"
SERVICES = ["dsql"]

# The relation lookup an interactive client issues to list tables matching a pattern.
_LIST_TABLES = (
    "SELECT n.nspname, c.relname, c.relkind FROM pg_catalog.pg_class c "
    "LEFT JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace "
    "WHERE c.relkind IN ('r','p','') AND n.nspname <> 'pg_catalog' "
    "AND n.nspname !~ '^pg_toast' AND n.nspname <> 'information_schema' "
    "AND c.relname OPERATOR(pg_catalog.~) %s COLLATE pg_catalog.default "
    "AND pg_catalog.pg_table_is_visible(c.oid) ORDER BY 1, 2"
)


@tags("axis:happy-path", "cap:c2", "cap:c3", "concern:data-plane", "concern:representation",
      "dp:native", "plane:data")
def run(ctx) -> None:
    """pg_catalog.pg_class answers a relname regex with the table just created and its primary-key
    index, the table-listing join returns it as a public ordinary table, and after DROP TABLE
    neither lookup returns it.
    """
    try:
        import psycopg
    except ImportError as exc:
        raise RequiredToolMissing(["psycopg"]) from exc

    dsql = ctx.client("dsql")
    created = dsql.create_cluster(
        deletionProtectionEnabled=False,
        tags={"Name": ctx.unique_name("sim2real-catalog-"), "sim2real": CHECK},
    )
    cluster_id = created["identifier"]
    ctx.on_cleanup(lambda cid=cluster_id: _delete(dsql, cid))
    assert re.fullmatch(r"[a-z0-9]{26}", cluster_id), (
        f"CreateCluster returned an identifier not of the documented shape: {cluster_id!r}"
    )

    endpoint = _endpoint_when_active(ctx, dsql, cluster_id)
    conn = _connect(ctx, psycopg, dsql, endpoint)
    ctx.on_cleanup(conn.close)

    prefix = "inv_" + ctx.unique_name("").lower()
    table = prefix + "_items"
    with conn.cursor() as cur:
        cur.execute(f"CREATE TABLE {table} (sku int PRIMARY KEY, label text)")
    conn.commit()

    relations = _relations(conn, prefix)
    assert relations == [(table, "r"), (f"{table}_pkey", "i")], (
        f"pg_class relname ~ '^{prefix}' returned {relations!r}"
    )
    listed = _listed(conn, f"^({prefix}.*)$")
    assert listed == [("public", table, "r")], f"the table-listing lookup returned {listed!r}"

    with conn.cursor() as cur:
        cur.execute(f"DROP TABLE {table}")
    conn.commit()

    relations = _relations(conn, prefix)
    assert relations == [], f"after DROP TABLE pg_class still returned {relations!r}"
    listed = _listed(conn, f"^({prefix}.*)$")
    assert listed == [], f"after DROP TABLE the table-listing lookup still returned {listed!r}"


def _relations(conn, prefix: str) -> list:
    with conn.cursor() as cur:
        cur.execute("SELECT relname, relkind FROM pg_catalog.pg_class WHERE relname ~ %s "
                    "ORDER BY relkind DESC, relname", ("^" + prefix,))
        rows = [(name, str(kind)) for name, kind in cur.fetchall()]
    conn.commit()
    return rows


def _listed(conn, pattern: str) -> list:
    with conn.cursor() as cur:
        cur.execute(_LIST_TABLES, (pattern,))
        rows = [(nsp, name, str(kind)) for nsp, name, kind in cur.fetchall()]
    conn.commit()
    return rows


def _endpoint_when_active(ctx, dsql, cluster_id: str) -> str:
    """Read GetCluster until ACTIVE; return the endpoint it publishes."""
    deadline = time.monotonic() + max(60.0, (ctx.time_left() or 600.0) - 120.0)
    gap = 2.0
    while True:
        cluster = dsql.get_cluster(identifier=cluster_id)
        if cluster["status"] == "ACTIVE":
            assert cluster.get("endpoint"), f"ACTIVE cluster lacks an endpoint: {cluster!r}"
            return cluster["endpoint"]
        if time.monotonic() > deadline:
            raise AssertionError(f"cluster never left {cluster['status']!r} before the deadline")
        time.sleep(gap)
        gap = min(gap * 1.5, 8.0)


def _connect(ctx, psycopg, dsql, endpoint: str):
    """Admin login with a fresh IAM token per attempt, retried while the endpoint warms up."""
    host, port = ctx.endpoint_host(endpoint, 5432)
    error = None
    for attempt in range(8):
        token = dsql.generate_db_connect_admin_auth_token(
            Hostname=endpoint, Region=ctx.region, ExpiresIn=900
        )
        try:
            return psycopg.connect(host=host, port=port, dbname="postgres", user="admin",
                                   password=token, sslmode="require", connect_timeout=20)
        except psycopg.OperationalError as exc:
            error = exc
            time.sleep(min(2.0 * (attempt + 1), 10.0))
    raise AssertionError(f"the cluster endpoint accepted no session: {error}")


def _delete(dsql, cluster_id: str) -> None:
    try:
        dsql.delete_cluster(identifier=cluster_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
