"""cast-forms-return-value-and-out-of-range-cast-rejected."""
from __future__ import annotations

import re
import time
from decimal import Decimal

from botocore.exceptions import ClientError

from behavioral_harness import tags
from fidelity_tests_runner import RequiredToolMissing

CHECK = "cast-forms-return-value-and-out-of-range-cast-rejected"
GROUP = "native-protocol"
SERVICES = ["dsql"]

_ID_RE = re.compile(r"^[a-z0-9]{26}$")
_ARN_RE = re.compile(r"^arn:aws(-[^:]+)?:dsql:[a-z0-9-]{1,20}:[0-9]{12}:cluster/[a-z0-9]{26}$")


def _active_endpoint(dsql, ctx, identifier):
    """The endpoint of the cluster once GetCluster reads ACTIVE, within the remaining time."""
    deadline = time.monotonic() + max(60.0, (ctx.time_left() or 300.0) - 90.0)
    status = None
    while time.monotonic() < deadline:
        got = dsql.get_cluster(identifier=identifier)
        status = got["status"]
        if status == "ACTIVE":
            return got["endpoint"]
        time.sleep(2)
    raise AssertionError(f"cluster did not reach ACTIVE; it read {status!r}")


def _session(psycopg, host, port, token):
    """An autocommit TLS session as admin, retried briefly while a new cluster warms up."""
    failure = None
    for attempt in range(8):
        try:
            return psycopg.connect(
                host=host, port=port, dbname="postgres", user="admin", password=token,
                sslmode="require", autocommit=True, connect_timeout=15,
            )
        except psycopg.OperationalError as exc:
            failure = exc
            time.sleep(min(2 * (attempt + 1), 10))
    raise AssertionError(f"no PostgreSQL session could be opened: {failure}")


def _scalar(conn, sql):
    """The single value, its decoded Python type and its column type OID for ``sql``."""
    with conn.cursor() as cur:
        cur.execute(sql)
        row = cur.fetchone()
        return row[0], cur.description[0].type_code


def _sql_refusal(psycopg, conn, sql):
    """``(sqlstate, primary message)`` of the error ``sql`` raises; a success raises instead."""
    try:
        with conn.cursor() as cur:
            cur.execute(sql)
            got = cur.fetchall()
    except psycopg.Error as exc:
        return exc.diag.sqlstate, exc.diag.message_primary
    raise AssertionError(f"{sql!r} was expected to fail but returned {got!r}")


def _drop_cluster(dsql, identifier):
    try:
        dsql.delete_cluster(identifier=identifier)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


@tags("axis:rejection", "cap:c2", "cap:c3", "concern:data-plane", "concern:negative-classes",
      "concern:representation", "dp:native", "plane:data")
def run(ctx) -> None:
    """The :: and CAST forms convert text to int4 and numeric(10,2), honouring the type modifier,
    while a value one past int4's range or numeric(10,2)'s precision is refused with SQLSTATE 22003.
    """
    try:
        import psycopg
    except ImportError as exc:
        raise RequiredToolMissing(["psycopg"]) from exc

    dsql = ctx.client("dsql")
    made = dsql.create_cluster(
        deletionProtectionEnabled=False,
        tags={"sim2real": CHECK, "Name": ctx.unique_name("sim2real-dsql-cast-")},
    )
    cid = made["identifier"]
    ctx.on_cleanup(lambda c=cid: _drop_cluster(dsql, c))
    assert _ID_RE.match(cid), f"CreateCluster returned an identifier of unexpected shape: {cid!r}"
    assert _ARN_RE.match(made["arn"]), f"CreateCluster returned an ARN of unexpected shape: {made['arn']!r}"

    endpoint = _active_endpoint(dsql, ctx, cid)
    token = dsql.generate_db_connect_admin_auth_token(
        Hostname=endpoint, Region=ctx.region, ExpiresIn=900
    )
    host, port = ctx.endpoint_host(endpoint, 5432)
    conn = _session(psycopg, host, port, token)
    try:
        value, oid = _scalar(conn, "SELECT '42'::int4")
        assert (value, type(value), oid) == (42, int, 23), (
            f"'42'::int4 returned {value!r} ({type(value).__name__}, oid {oid!r})"
        )
        value, oid = _scalar(conn, "SELECT CAST('42' AS integer)")
        assert (value, type(value), oid) == (42, int, 23), (
            f"CAST('42' AS integer) returned {value!r} ({type(value).__name__}, oid {oid!r})"
        )
        value, oid = _scalar(conn, "SELECT '1.50'::numeric(10,2)")
        assert (value, oid) == (Decimal("1.50"), 1700) and str(value) == "1.50", (
            f"'1.50'::numeric(10,2) returned {value!r} (oid {oid!r})"
        )
        # The type modifier rounds to scale 2, half away from zero.
        value, _ = _scalar(conn, "SELECT '1.505'::numeric(10,2)")
        assert str(value) == "1.51", f"'1.505'::numeric(10,2) returned {value!r}, expected 1.51"
        value, oid = _scalar(conn, "SELECT CAST('1.505' AS numeric(10,2))")
        assert (value, oid) == (Decimal("1.51"), 1700) and str(value) == "1.51", (
            f"CAST('1.505' AS numeric(10,2)) returned {value!r} (oid {oid!r}), expected 1.51"
        )

        # At each limit the cast succeeds in both forms; one past it is refused in both forms.
        for sql in ("SELECT '2147483647'::int4", "SELECT CAST('2147483647' AS integer)"):
            value, _ = _scalar(conn, sql)
            assert value == 2147483647, f"{sql!r} returned {value!r}"
        for sql in ("SELECT '2147483648'::int4", "SELECT CAST('2147483648' AS integer)"):
            got = _sql_refusal(psycopg, conn, sql)
            assert got == ("22003", 'value "2147483648" is out of range for type integer'), (
                f"{sql!r} was refused with {got!r}"
            )
        for sql in ("SELECT '99999999.99'::numeric(10,2)",
                    "SELECT CAST('99999999.99' AS numeric(10,2))"):
            value, _ = _scalar(conn, sql)
            assert str(value) == "99999999.99", f"{sql!r} returned {value!r}"
        for sql in ("SELECT '100000000.00'::numeric(10,2)",
                    "SELECT CAST('100000000.00' AS numeric(10,2))"):
            got = _sql_refusal(psycopg, conn, sql)
            assert got == ("22003", "numeric field overflow"), f"{sql!r} was refused with {got!r}"

        # A refused statement leaves the session usable.
        value, _ = _scalar(conn, "SELECT CAST('-7' AS int4) + 1")
        assert value == -6, f"the session after the refusals computed {value!r}, expected -6"
    finally:
        conn.close()


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
