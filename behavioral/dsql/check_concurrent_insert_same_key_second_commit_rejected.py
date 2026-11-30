"""concurrent-insert-same-key-second-commit-rejected."""
from __future__ import annotations

import importlib.util
import time

from botocore.exceptions import ClientError

from fidelity_tests_runner import RequiredToolMissing

from behavioral_harness import tags

CHECK = "concurrent-insert-same-key-second-commit-rejected"
GROUP = "transactions"
SERVICES = ["dsql"]

_READY_S = 600.0
_DIAL_S = 180.0
_DATA_CONFLICT = ("40001", "change conflicts with another transaction (OC000)")


@tags("axis:rejection", "cap:c2", "cap:c3", "concern:data-plane", "concern:negative-classes",
      "dp:native", "plane:data")
def run(ctx) -> None:
    """Two open transactions that each INSERT the same new primary key both run their statement at
    once; the one that commits second is refused with 40001 OC000 and leaves no row, while inserts
    of different keys both commit, and a serial retry of the refused insert meets the duplicate key."""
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
    host = _active_endpoint(dsql, cluster_id)
    token = dsql.generate_db_connect_admin_auth_token(Hostname=host, Region=ctx.region, ExpiresIn=900)
    table = ctx.unique_name("sim2real_ins_").replace("-", "_")

    first = _open_session(ctx, host, token)
    second = _open_session(ctx, host, token)
    try:
        _run(first, f"CREATE TABLE {table} (id INT PRIMARY KEY, who TEXT)")
        first.commit()
        _catalog_ready(second, table)

        # Control: concurrent inserts of different keys do not conflict.
        _run(first, f"INSERT INTO {table} VALUES (10, 'first')")
        _run(second, f"INSERT INTO {table} VALUES (11, 'second')")
        first.commit()
        second.commit()
        both = _select(first, f"SELECT id, who FROM {table} ORDER BY id")
        first.rollback()
        assert both == [(10, "first"), (11, "second")], (
            f"two concurrent inserts of distinct keys should both commit; the table holds {both!r}"
        )

        # The same new key from both sessions: neither statement waits or fails before commit.
        _run(first, f"INSERT INTO {table} VALUES (20, 'first')")
        _run(second, f"INSERT INTO {table} VALUES (20, 'second')")
        first.commit()
        refused = _commit_refusal(second)
        assert refused == _DATA_CONFLICT, (
            f"the second commit of an INSERT of an already committed key answered {refused!r}, "
            f"expected {_DATA_CONFLICT!r}"
        )

        reader = _open_session(ctx, host, token)
        try:
            winner = _select(reader, f"SELECT who FROM {table} WHERE id = 20")
            total = _select(reader, f"SELECT count(*) FROM {table}")
            reader.rollback()
        finally:
            reader.close()
        assert winner == [("first",)], (
            f"key 20 should hold only the first committer's row; an independent session reads {winner!r}"
        )
        assert total == [(3,)], f"the table should hold 3 rows after the refused commit; count is {total!r}"

        # A serial retry of the refused insert now sees the committed row.
        retry = _statement_refusal(second, f"INSERT INTO {table} VALUES (20, 'second')")
        assert retry == ("23505", f'duplicate key value violates unique constraint "{table}_pkey"'), (
            f"retrying the refused insert after the winner committed answered {retry!r}"
        )
        _run(second, f"INSERT INTO {table} VALUES (21, 'second')")
        second.commit()
        last = _select(first, f"SELECT who FROM {table} WHERE id = 21")
        first.rollback()
        assert last == [("second",)], (
            f"the refused session should still commit a fresh key; another session reads {last!r}"
        )
    finally:
        first.close()
        second.close()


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


def _active_endpoint(dsql, cluster_id: str) -> str:
    """The endpoint of the cluster once GetCluster reports it ACTIVE."""
    deadline = time.monotonic() + _READY_S
    while True:
        state = dsql.get_cluster(identifier=cluster_id)
        if state["status"] in ("ACTIVE", "FAILED"):
            break
        if time.monotonic() >= deadline:
            raise AssertionError(f"cluster still {state['status']!r} after {_READY_S}s")
        time.sleep(2)
    assert state["status"] == "ACTIVE", f"cluster settled in {state['status']!r}, expected 'ACTIVE'"
    assert state.get("endpoint"), "an ACTIVE cluster published no endpoint"
    return state["endpoint"]


def _open_session(ctx, host: str, token: str):
    """A TLS session as admin; a fresh cluster may refuse the first logins while it warms up."""
    import psycopg
    db_host, port = ctx.endpoint_host(host, 5432)
    deadline = time.monotonic() + _DIAL_S
    while True:
        try:
            return psycopg.connect(host=db_host, port=port, dbname="postgres", user="admin",
                                   password=token, sslmode="require", connect_timeout=20)
        except psycopg.OperationalError as exc:
            if time.monotonic() >= deadline:
                raise AssertionError(f"no SQL session within {_DIAL_S}s: {exc}") from exc
            time.sleep(2)


def _run(conn, statement: str) -> None:
    with conn.cursor() as cur:
        cur.execute(statement)


def _select(conn, statement: str) -> list[tuple]:
    with conn.cursor() as cur:
        cur.execute(statement)
        return [tuple(row) for row in cur.fetchall()]


def _commit_refusal(conn) -> tuple[str, str]:
    """(SQLSTATE, primary message) of a COMMIT that must be refused; a commit that succeeds raises."""
    import psycopg
    try:
        conn.commit()
    except psycopg.Error as exc:
        conn.rollback()
        return exc.sqlstate, exc.diag.message_primary
    raise AssertionError("the commit was expected to be refused, but it succeeded")


def _statement_refusal(conn, statement: str) -> tuple[str, str]:
    """(SQLSTATE, primary message) of a statement that must be refused; success raises."""
    import psycopg
    try:
        _run(conn, statement)
    except psycopg.Error as exc:
        conn.rollback()
        return exc.sqlstate, exc.diag.message_primary
    conn.rollback()
    raise AssertionError(f"{statement!r} was expected to be refused, but it succeeded")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
