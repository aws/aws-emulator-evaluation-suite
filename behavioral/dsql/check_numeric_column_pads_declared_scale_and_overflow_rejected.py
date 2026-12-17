"""numeric-column-pads-declared-scale-and-overflow-rejected."""
from __future__ import annotations

import decimal
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags
from fidelity_tests_runner import RequiredToolMissing

CHECK = "numeric-column-pads-declared-scale-and-overflow-rejected"
GROUP = "native-sql-types"
SERVICES = ["dsql"]

# numeric(10,2) holds 8 integer digits: 99999999.99 is the largest value, 100000000 overflows.
_AT_LIMIT = "99999999.99"
_PAST_LIMIT = "100000000.00"


@tags("axis:rejection", "cap:c2", "cap:c3", "concern:data-plane", "concern:negative-classes",
      "concern:representation", "dp:native", "plane:data")
def run(ctx) -> None:
    """A numeric(10,2) column stores 1.5 as 1.50 and a 1.5::numeric(10,2) cast yields 1.50; the
    column takes 99999999.99 but refuses 100000000.00 with SQLSTATE 22003 and stores nothing.

    Reference: https://docs.aws.amazon.com/aurora-dsql/latest/userguide/working-with-postgresql-compatibility-supported-data-types.html
    """
    try:
        import psycopg
    except ImportError as exc:
        raise RequiredToolMissing(["psycopg"]) from exc

    dsql = ctx.client("dsql")
    created = dsql.create_cluster(
        deletionProtectionEnabled=False,
        tags={"Name": ctx.unique_name("sim2real-numeric-"), "sim2real": CHECK},
    )
    cluster_id = created["identifier"]
    ctx.on_cleanup(lambda cid=cluster_id: _remove_cluster(dsql, cid))
    assert re.fullmatch(r"[a-z0-9]{26}", cluster_id), (
        f"CreateCluster returned an identifier not of the documented shape: {cluster_id!r}"
    )

    endpoint = _wait_active(ctx, dsql, cluster_id)
    conn = _session(ctx, psycopg, dsql, endpoint)
    ctx.on_cleanup(conn.close)

    table = "amt_" + ctx.unique_name("").lower()
    with conn.cursor() as cur:
        cur.execute(f"CREATE TABLE {table} (id int PRIMARY KEY, amount numeric(10,2))")
    conn.commit()

    with conn.cursor() as cur:
        cur.execute(f"INSERT INTO {table} (id, amount) VALUES (1, 1.5)")
    conn.commit()

    with conn.cursor() as cur:
        cur.execute(f"SELECT amount, amount::text FROM {table} WHERE id = 1")
        stored = cur.fetchone()
        cur.execute("SELECT 1.5::numeric(10,2), (1.5::numeric(10,2))::text")
        cast = cur.fetchone()
    conn.commit()
    for label, got in (("stored column", stored), ("literal cast", cast)):
        assert got is not None, f"{label}: no row came back"
        value, text = got
        assert text == "1.50", f"{label}: text form was {text!r}, expected '1.50'"
        assert isinstance(value, decimal.Decimal) and str(value) == "1.50", (
            f"{label}: value read back as {value!r}, expected Decimal('1.50') with scale 2"
        )

    with conn.cursor() as cur:
        cur.execute(
            "SELECT data_type, numeric_precision, numeric_scale FROM information_schema.columns "
            "WHERE table_name = %s AND column_name = 'amount'",
            (table,),
        )
        declared = cur.fetchall()
    conn.commit()
    assert declared == [("numeric", 10, 2)], f"information_schema.columns reported {declared!r}"

    with conn.cursor() as cur:
        cur.execute(f"INSERT INTO {table} (id, amount) VALUES (2, {_AT_LIMIT})")
    conn.commit()

    refused = None
    try:
        with conn.cursor() as cur:
            cur.execute(f"INSERT INTO {table} (id, amount) VALUES (3, {_PAST_LIMIT})")
        conn.commit()
    except psycopg.Error as exc:
        conn.rollback()
        refused = (exc.sqlstate, exc.diag.message_primary)
    assert refused is not None, f"INSERT of {_PAST_LIMIT} into numeric(10,2) was accepted"
    assert refused == ("22003", "numeric field overflow"), (
        f"INSERT of {_PAST_LIMIT} was refused with {refused!r}"
    )

    with conn.cursor() as cur:
        cur.execute(f"SELECT id, amount::text FROM {table} WHERE id IN (2, 3) ORDER BY id")
        rows = cur.fetchall()
    conn.commit()
    assert rows == [(2, _AT_LIMIT)], (
        f"rows 2 and 3 read back as {rows!r}: expected only the at-limit value, nothing for the refused one"
    )


def _wait_active(ctx, dsql, cluster_id: str) -> str:
    """The cluster's endpoint once GetCluster reports ACTIVE."""
    deadline = time.monotonic() + max(60.0, (ctx.time_left() or 600.0) - 120.0)
    pause = 2.0
    while True:
        cluster = dsql.get_cluster(identifier=cluster_id)
        if cluster["status"] == "ACTIVE":
            assert cluster.get("endpoint"), f"ACTIVE cluster has no endpoint: {cluster!r}"
            return cluster["endpoint"]
        if time.monotonic() > deadline:
            raise AssertionError(f"cluster status was still {cluster['status']!r} at the deadline")
        time.sleep(pause)
        pause = min(pause * 1.5, 8.0)


def _session(ctx, psycopg, dsql, endpoint: str):
    """An admin session over TLS, retried while a fresh cluster still refuses connections."""
    host, port = ctx.endpoint_host(endpoint, 5432)
    failure = None
    for attempt in range(8):
        token = dsql.generate_db_connect_admin_auth_token(
            Hostname=endpoint, Region=ctx.region, ExpiresIn=900
        )
        try:
            return psycopg.connect(host=host, port=port, dbname="postgres", user="admin",
                                   password=token, sslmode="require", connect_timeout=20)
        except psycopg.OperationalError as exc:
            failure = exc
            time.sleep(min(2.0 * (attempt + 1), 10.0))
    raise AssertionError(f"could not open a session on the cluster endpoint: {failure}")


def _remove_cluster(dsql, cluster_id: str) -> None:
    try:
        dsql.delete_cluster(identifier=cluster_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
