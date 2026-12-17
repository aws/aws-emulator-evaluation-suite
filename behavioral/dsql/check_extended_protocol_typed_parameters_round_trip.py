"""extended-protocol-typed-parameters-round-trip."""
from __future__ import annotations

import datetime as dt
import re
import time
import uuid
from decimal import Decimal

from botocore.exceptions import ClientError

from behavioral_harness import tags
from fidelity_tests_runner import RequiredToolMissing

CHECK = "extended-protocol-typed-parameters-round-trip"
GROUP = "native-protocol"
SERVICES = ["dsql"]

_ID_RE = re.compile(r"^[a-z0-9]{26}$")
_ARN_RE = re.compile(r"^arn:aws(-[^:]+)?:dsql:[a-z0-9-]{1,20}:[0-9]{12}:cluster/[a-z0-9]{26}$")

# PostgreSQL type OIDs, in column order: uuid, int4, int8, bool, numeric, timestamptz.
_OIDS = [2950, 23, 20, 16, 1700, 1184]
_COLUMNS = "id, small_n, big_n, flag, amount, seen_at"


def _wait_active(dsql, ctx, identifier):
    """Poll GetCluster until the cluster reads ACTIVE, bounded by the check's remaining time."""
    deadline = time.monotonic() + max(60.0, (ctx.time_left() or 300.0) - 90.0)
    last = None
    while time.monotonic() < deadline:
        last = dsql.get_cluster(identifier=identifier)
        if last["status"] == "ACTIVE":
            return last
        time.sleep(2)
    raise AssertionError(f"cluster never read ACTIVE; last status {last and last['status']!r}")


def _open_session(psycopg, host, port, token):
    """A TLS session as the admin role; new clusters may refuse the first attempts briefly."""
    last = None
    for attempt in range(8):
        try:
            return psycopg.connect(
                host=host, port=port, dbname="postgres", user="admin", password=token,
                sslmode="require", autocommit=True, connect_timeout=15,
            )
        except psycopg.OperationalError as exc:
            last = exc
            time.sleep(min(2 * (attempt + 1), 10))
    raise AssertionError(f"could not open a PostgreSQL session: {last}")


def _ok(pq, res, expected):
    """Raise with the server's message unless the libpq result has the expected status."""
    assert res.status == expected, (
        f"expected {expected!r}, got {pq.ExecStatus(res.status)!r}: {res.error_message!r}"
    )
    return res


def _delete_cluster(dsql, identifier):
    try:
        dsql.delete_cluster(identifier=identifier)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


@tags("axis:happy-path", "cap:c2", "cap:c3", "concern:data-plane", "concern:representation",
      "dp:native", "plane:data")
def run(ctx) -> None:
    """Parameters bound over the extended query protocol as uuid, int4, int8, bool, numeric and
    timestamptz are stored and read back with the same values and column types, and one named
    prepared statement runs twice with different bound values.
    """
    try:
        import psycopg
        from psycopg import pq
        from psycopg.types.numeric import Int4, Int8
    except ImportError as exc:
        raise RequiredToolMissing(["psycopg"]) from exc

    dsql = ctx.client("dsql")
    created = dsql.create_cluster(
        deletionProtectionEnabled=False,
        tags={"sim2real": CHECK, "Name": ctx.unique_name("sim2real-dsql-xproto-")},
    )
    identifier = created["identifier"]
    ctx.on_cleanup(lambda cid=identifier: _delete_cluster(dsql, cid))
    assert _ID_RE.match(identifier), f"cluster identifier has an unexpected shape: {identifier!r}"
    assert _ARN_RE.match(created["arn"]), f"cluster ARN has an unexpected shape: {created['arn']!r}"

    endpoint = _wait_active(dsql, ctx, identifier)["endpoint"]
    token = dsql.generate_db_connect_admin_auth_token(
        Hostname=endpoint, Region=ctx.region, ExpiresIn=900
    )
    host, port = ctx.endpoint_host(endpoint, 5432)
    conn = _open_session(psycopg, host, port, token)
    try:
        table = "typed_values"
        conn.execute(
            f"CREATE TABLE {table} (id uuid PRIMARY KEY, small_n int4, big_n int8, "
            "flag boolean, amount numeric(12,2), seen_at timestamptz)"
        )

        # Row 1: psycopg's server-side binding sends Parse with typed parameters, then Bind/Execute.
        first_id = uuid.UUID("3f2a9c4e-8b1d-4e6f-a7c2-5d9e0b1f6a38")
        first = (
            first_id, Int4(-2147483648), Int8(9007199254740993), True, Decimal("-98765.43"),
            dt.datetime(2026, 3, 4, 5, 6, 7, 890123,
                        tzinfo=dt.timezone(dt.timedelta(hours=5, minutes=30))),
        )
        with conn.cursor() as cur:
            cur.execute(f"INSERT INTO {table} ({_COLUMNS}) VALUES (%s, %s, %s, %s, %s, %s)", first)
            assert cur.rowcount == 1, f"INSERT of the typed row reported rowcount {cur.rowcount!r}"
            cur.execute(f"SELECT {_COLUMNS} FROM {table} WHERE id = %s", (first_id,))
            got = cur.fetchone()
            oids = [col.type_code for col in cur.description]
        assert oids == _OIDS, f"result column type OIDs were {oids!r}, expected {_OIDS!r}"
        assert got is not None, "the inserted typed row was not read back"
        expected = (first_id, -2147483648, 9007199254740993, True, Decimal("-98765.43"), first[5])
        assert tuple(got) == expected, f"typed row read back as {got!r}, expected {expected!r}"
        py_types = [type(v).__name__ for v in got]
        assert py_types == ["UUID", "int", "int", "bool", "Decimal", "datetime"], (
            f"typed row decoded as {py_types!r}"
        )
        assert str(got[4]) == "-98765.43", f"numeric(12,2) lost its scale: {str(got[4])!r}"
        assert got[5].utcoffset() is not None, f"timestamptz came back naive: {got[5]!r}"

        # One named statement, parsed once with explicit parameter OIDs, bound and executed twice.
        pgconn = conn.pgconn
        _ok(pq, pgconn.prepare(
            b"typed_insert",
            f"INSERT INTO {table} ({_COLUMNS}) VALUES ($1, $2, $3, $4, $5, $6)".encode(),
            _OIDS,
        ), pq.ExecStatus.COMMAND_OK)
        desc = _ok(pq, pgconn.describe_prepared(b"typed_insert"), pq.ExecStatus.COMMAND_OK)
        declared = [desc.param_type(i) for i in range(desc.nparams)]
        assert declared == _OIDS, f"prepared statement parameter OIDs were {declared!r}"

        bound = {
            uuid.UUID("0b7e4d21-c3a5-4f88-9e16-2a4c7d8b5f90"):
                (b"7", b"-4611686018427387904", b"false", b"0.05", b"2025-12-31 23:59:59.5+00"),
            uuid.UUID("d41c8a6f-2e97-4b53-8f0a-91c6e3b7a254"):
                (b"2147483647", b"42", b"true", b"9999999999.99", b"2000-02-29 12:00:00-08"),
        }
        for row_id, values in bound.items():
            res = _ok(pq, pgconn.exec_prepared(b"typed_insert", [str(row_id).encode(), *values]),
                      pq.ExecStatus.COMMAND_OK)
            assert res.command_status == b"INSERT 0 1", (
                f"prepared INSERT reported {res.command_status!r}"
            )

        with conn.cursor() as cur:
            cur.execute(
                f"SELECT {_COLUMNS} FROM {table} WHERE id IN (%s, %s) ORDER BY small_n",
                tuple(bound),
            )
            rows = [tuple(r) for r in cur.fetchall()]
        utc = dt.timezone.utc
        want = [
            (uuid.UUID("0b7e4d21-c3a5-4f88-9e16-2a4c7d8b5f90"), 7, -4611686018427387904, False,
             Decimal("0.05"), dt.datetime(2025, 12, 31, 23, 59, 59, 500000, tzinfo=utc)),
            (uuid.UUID("d41c8a6f-2e97-4b53-8f0a-91c6e3b7a254"), 2147483647, 42, True,
             Decimal("9999999999.99"),
             dt.datetime(2000, 2, 29, 20, 0, 0, tzinfo=utc)),
        ]
        assert rows == want, f"rows inserted by the prepared statement read back as {rows!r}"

        with conn.cursor() as cur:
            cur.execute(f"SELECT count(*) FROM {table}")
            total = cur.fetchone()[0]
        assert total == 3, f"table holds {total!r} rows after three inserts, expected 3"
    finally:
        conn.close()


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
