"""timestamp-with-time-zone-long-form-column-reads-back-timestamptz."""
from __future__ import annotations

import datetime
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags
from fidelity_tests_runner import RequiredToolMissing

CHECK = "timestamp-with-time-zone-long-form-column-reads-back-timestamptz"
GROUP = "native-sql-types"
SERVICES = ["dsql"]

# One instant written with a +02:00 offset; read back it must be the same instant, microseconds kept.
_WRITTEN = "2024-03-01 12:34:56.123456+02:00"
_INSTANT = datetime.datetime(2024, 3, 1, 10, 34, 56, 123456, tzinfo=datetime.timezone.utc)


@tags("axis:happy-path", "cap:c2", "cap:c3", "concern:data-plane", "concern:representation",
      "dp:native", "plane:data")
def run(ctx) -> None:
    """A column declared timestamp(6) with time zone is the same type as timestamptz: both store the
    written instant to the microsecond, pg_typeof names it, and information_schema reports
    'timestamp with time zone' with datetime_precision 6.

    Reference: https://docs.aws.amazon.com/aurora-dsql/latest/userguide/working-with-postgresql-compatibility-supported-data-types.html
    """
    try:
        import psycopg
    except ImportError as exc:
        raise RequiredToolMissing(["psycopg"]) from exc

    dsql = ctx.client("dsql")
    created = dsql.create_cluster(
        deletionProtectionEnabled=False,
        tags={"Name": ctx.unique_name("sim2real-tstz-"), "sim2real": CHECK},
    )
    cluster_id = created["identifier"]
    ctx.on_cleanup(lambda cid=cluster_id: _drop_cluster(dsql, cid))
    assert re.fullmatch(r"[a-z0-9]{26}", cluster_id), (
        f"CreateCluster returned an identifier not of the documented shape: {cluster_id!r}"
    )

    endpoint = _active_endpoint(ctx, dsql, cluster_id)
    conn = _open_session(ctx, psycopg, dsql, endpoint)
    ctx.on_cleanup(conn.close)

    table = "evt_" + ctx.unique_name("").lower()
    _ddl(conn, f"CREATE TABLE {table} (id int PRIMARY KEY, "
               f"long_form timestamp(6) with time zone, short_form timestamptz)")

    with conn.cursor() as cur:
        cur.execute(f"INSERT INTO {table} (id, long_form, short_form) VALUES (1, %s, %s)",
                    (_WRITTEN, _WRITTEN))
    conn.commit()

    with conn.cursor() as cur:
        cur.execute(f"SELECT long_form, short_form, pg_typeof(long_form)::text, "
                    f"pg_typeof(short_form)::text FROM {table} WHERE id = 1")
        row = cur.fetchone()
    conn.commit()
    assert row is not None, f"the inserted row was not read back from {table}"
    long_value, short_value, long_type, short_type = row
    assert long_type == "timestamp with time zone", f"pg_typeof(long_form) was {long_type!r}"
    assert short_type == "timestamp with time zone", f"pg_typeof(short_form) was {short_type!r}"
    for label, value in (("long_form", long_value), ("short_form", short_value)):
        assert isinstance(value, datetime.datetime) and value.tzinfo is not None, (
            f"{label} did not read back as an aware timestamp: {value!r}"
        )
        assert value == _INSTANT, f"{label} read back {value.isoformat()!r}, expected {_INSTANT.isoformat()!r}"

    with conn.cursor() as cur:
        cur.execute(
            "SELECT column_name, data_type, datetime_precision FROM information_schema.columns "
            "WHERE table_name = %s AND column_name IN ('long_form', 'short_form') ORDER BY column_name",
            (table,),
        )
        columns = cur.fetchall()
    conn.commit()
    assert columns == [
        ("long_form", "timestamp with time zone", 6),
        ("short_form", "timestamp with time zone", 6),
    ], f"information_schema.columns reported {columns!r}"


def _ddl(conn, statement: str) -> None:
    with conn.cursor() as cur:
        cur.execute(statement)
    conn.commit()


def _active_endpoint(ctx, dsql, cluster_id: str) -> str:
    """Poll GetCluster until ACTIVE and return the published endpoint."""
    deadline = time.monotonic() + max(60.0, (ctx.time_left() or 600.0) - 120.0)
    delay = 2.0
    while True:
        cluster = dsql.get_cluster(identifier=cluster_id)
        if cluster["status"] == "ACTIVE":
            endpoint = cluster.get("endpoint")
            assert endpoint, f"ACTIVE cluster published no endpoint: {cluster!r}"
            return endpoint
        if time.monotonic() > deadline:
            raise AssertionError(f"cluster still {cluster['status']!r} when the wait ran out")
        time.sleep(delay)
        delay = min(delay * 1.5, 8.0)


def _open_session(ctx, psycopg, dsql, endpoint: str):
    """Connect as admin with an IAM token; a just-ACTIVE cluster may refuse the first attempts."""
    host, port = ctx.endpoint_host(endpoint, 5432)
    last = None
    for attempt in range(8):
        token = dsql.generate_db_connect_admin_auth_token(
            Hostname=endpoint, Region=ctx.region, ExpiresIn=900
        )
        try:
            return psycopg.connect(host=host, port=port, dbname="postgres", user="admin",
                                   password=token, sslmode="require", connect_timeout=20)
        except psycopg.OperationalError as exc:
            last = exc
            time.sleep(min(2.0 * (attempt + 1), 10.0))
    raise AssertionError(f"no SQL session could be opened on the cluster endpoint: {last}")


def _drop_cluster(dsql, cluster_id: str) -> None:
    try:
        dsql.delete_cluster(identifier=cluster_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
