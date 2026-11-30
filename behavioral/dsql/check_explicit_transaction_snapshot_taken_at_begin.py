"""explicit-transaction-snapshot-taken-at-begin."""
from __future__ import annotations

import importlib.util
import time

from botocore.exceptions import ClientError

from fidelity_tests_runner import RequiredToolMissing

from behavioral_harness import tags

CHECK = "explicit-transaction-snapshot-taken-at-begin"
GROUP = "transactions"
SERVICES = ["dsql"]

_READY_S = 600.0
_DIAL_S = 180.0


@tags("axis:happy-path", "cap:c2", "cap:c3", "concern:data-plane", "dp:native", "plane:data")
def run(ctx) -> None:
    """An explicit transaction reads the snapshot taken when BEGIN ran: a row another session commits
    after BEGIN but before the transaction's first statement stays invisible to it, and becomes
    visible once that transaction ends."""
    missing = [m for m in ("psycopg",) if importlib.util.find_spec(m) is None]
    if missing:
        raise RequiredToolMissing(missing, "module")
    dsql = ctx.client("dsql")
    cluster_id = dsql.create_cluster(
        deletionProtectionEnabled=False,
        tags={"sim2real": CHECK, "Name": ctx.unique_name("sim2real-behav-dsql-")},
    )["identifier"]
    ctx.on_cleanup(_teardown(lambda: dsql.delete_cluster(identifier=cluster_id),
                             "ResourceNotFoundException"))
    host = _ready_host(dsql, cluster_id)
    token = dsql.generate_db_connect_admin_auth_token(Hostname=host, Region=ctx.region, ExpiresIn=900)
    table = ctx.unique_name("sim2real_snap_").replace("-", "_")

    reader = _login(ctx, host, token)
    writer = _login(ctx, host, token)
    try:
        _exec(writer, f"CREATE TABLE {table} (id INT PRIMARY KEY, label TEXT)")
        _exec(writer, f"INSERT INTO {table} VALUES (1, 'before-begin')")
        _catalog_ready(reader, table)

        # The reader opens its transaction; no statement has run in it yet.
        _exec(reader, "BEGIN")
        _exec(writer, f"INSERT INTO {table} VALUES (2, 'after-begin')")
        committed = _rows(writer, f"SELECT id FROM {table} ORDER BY id")
        assert committed == [(1,), (2,)], f"the writer should read both of its commits; it reads {committed!r}"

        inside = _rows(reader, f"SELECT id, label FROM {table} ORDER BY id")
        assert inside == [(1, "before-begin")], (
            "a row committed after BEGIN must be outside the transaction's snapshot even though the "
            f"transaction ran no statement before it; the open transaction reads {inside!r}"
        )
        _exec(writer, f"INSERT INTO {table} VALUES (3, 'after-first-read')")
        still = _rows(reader, f"SELECT count(*) FROM {table}")
        assert still == [(1,)], f"the open transaction's snapshot moved: count is {still!r}, expected 1"
        _exec(reader, "COMMIT")

        after = _rows(reader, f"SELECT id, label FROM {table} ORDER BY id")
        assert after == [(1, "before-begin"), (2, "after-begin"), (3, "after-first-read")], (
            f"once the transaction ended, a new statement should read every committed row; it reads {after!r}"
        )
    finally:
        reader.close()
        writer.close()


def _catalog_ready(conn, table: str) -> None:
    """A first read of a table another session created; a stale catalog answers 40001 once."""
    import psycopg
    for attempt in range(5):
        try:
            with conn.cursor() as cur:
                cur.execute(f"SELECT count(*) FROM {table}")
                cur.fetchall()
            if not conn.autocommit:
                conn.rollback()
            return
        except psycopg.Error as exc:
            if exc.sqlstate != "40001" or attempt == 4:
                raise
            if not conn.autocommit:
                conn.rollback()
            time.sleep(2 ** attempt * 0.5)


def _teardown(undo, *gone_codes: str):
    """A cleanup that runs ``undo`` and raises on every error but the resource's not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise

    return run_undo


def _ready_host(dsql, cluster_id: str) -> str:
    """Poll GetCluster to a settled status and return the endpoint of an ACTIVE cluster."""
    deadline = time.monotonic() + _READY_S
    while True:
        cluster = dsql.get_cluster(identifier=cluster_id)
        if cluster["status"] in ("ACTIVE", "FAILED"):
            break
        if time.monotonic() >= deadline:
            raise AssertionError(f"cluster still {cluster['status']!r} after {_READY_S}s")
        time.sleep(2)
    assert cluster["status"] == "ACTIVE", f"cluster settled in {cluster['status']!r}, expected 'ACTIVE'"
    assert cluster.get("endpoint"), "an ACTIVE cluster published no endpoint"
    return cluster["endpoint"]


def _login(ctx, host: str, token: str):
    """An autocommit TLS session as admin, so BEGIN and COMMIT are sent exactly where written."""
    import psycopg
    db_host, port = ctx.endpoint_host(host, 5432)
    deadline = time.monotonic() + _DIAL_S
    while True:
        try:
            return psycopg.connect(host=db_host, port=port, dbname="postgres", user="admin",
                                   password=token, sslmode="require", connect_timeout=20,
                                   autocommit=True)
        except psycopg.OperationalError as exc:
            if time.monotonic() >= deadline:
                raise AssertionError(f"no SQL session within {_DIAL_S}s: {exc}") from exc
            time.sleep(2)


def _exec(conn, statement: str) -> None:
    with conn.cursor() as cur:
        cur.execute(statement)


def _rows(conn, statement: str) -> list[tuple]:
    with conn.cursor() as cur:
        cur.execute(statement)
        return [tuple(row) for row in cur.fetchall()]


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
