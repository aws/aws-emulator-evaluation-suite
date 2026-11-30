"""copy-from-stdin-bulk-load-rejects-a-malformed-row."""

from __future__ import annotations

import secrets
import decimal
import hashlib
import io
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "copy-from-stdin-bulk-load-rejects-a-malformed-row"
GROUP = 'bulk-load'
SERVICES = ['rds']

_DB = "simparitydb"
_USER = "sim2real"
_PASS = "S2r" + secrets.token_urlsafe(18)
_GOOD = "sim2real_copy_bulk"
_BINARY = "sim2real_copy_binary"
_BAD = "sim2real_copy_bad"
_ROWS = 50000
#: The 1-based line the malformed datum sits on. Deliberately deep into the stream so the
#: effect-absent assertion (zero rows) rules out an implementation that commits the valid prefix.
_BAD_LINE = 25000
_TAGS = [
    {"Key": "sim2real:managed", "Value": "true"},
    {"Key": "sim2real:prefix", "Value": "sim2real-behav"},
    {"Key": "sim2real", "Value": "copy-from-stdin"},
]
#: A db.t4g.micro postgres instance reaches 'available' in about five minutes.
_AVAILABLE_TIMEOUT_S = 1500.0
#: Inline teardown deadline for the instance delete.
_DELETE_TIMEOUT_S = 1500.0
_DDL = "(id INT PRIMARY KEY, label TEXT NOT NULL, amount NUMERIC(12,4) NOT NULL, tag TEXT)"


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


def _wait_instance_available(rds, inst_id, *, timeout_s=_AVAILABLE_TIMEOUT_S):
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


def _delete_instance_and_wait(rds, inst_id, *, timeout_s=_DELETE_TIMEOUT_S):
    """Delete a DB instance and poll until it is gone; False when the deadline passes first.
    Errors other than not-found and a transient refusing state raise."""
    deadline = time.monotonic() + timeout_s
    while True:
        try:
            rds.delete_db_instance(DBInstanceIdentifier=inst_id, SkipFinalSnapshot=True,
                                   DeleteAutomatedBackups=True)
            break
        except ClientError as exc:
            code = exc.response.get("Error", {}).get("Code")
            if code == "DBInstanceNotFound":
                return True
            if code != "InvalidDBInstanceState":
                raise
            if time.monotonic() >= deadline:
                return False
            time.sleep(2)
    gone = _poll(lambda: _instance(rds, inst_id), lambda i: i is None,
                 timeout_s=max(60.0, deadline - time.monotonic()), interval_s=20)
    return gone is None


def _delete_sg_and_wait(ec2, sg_id, *, timeout_s=600.0):
    """Delete a security group, retrying while a deleting DB instance still holds its ENI; False
    when the deadline passes first, and any other error raises."""
    deadline = time.monotonic() + timeout_s
    while True:
        try:
            ec2.delete_security_group(GroupId=sg_id)
            return True
        except ClientError as exc:
            code = exc.response.get("Error", {}).get("Code")
            if code == "InvalidGroup.NotFound":
                return True
            if code != "DependencyViolation":
                raise
            if time.monotonic() >= deadline:
                return False
            time.sleep(2)


def _not_deleted(what):
    raise RuntimeError(f"{what} was not deleted within the cleanup window")


def _open_sg(ctx, port):
    """A security group in the run's shared network admitting only the in-VPC runner on TCP *port*."""
    ec2 = ctx.client("ec2")
    vpcs = ec2.describe_vpcs(Filters=[{"Name": "vpc-id", "Values": [ctx.network().vpc_id]}]).get("Vpcs", [])
    if not vpcs:
        raise AssertionError(f"the run's shared network {ctx.network().vpc_id} is not visible")
    sg_id = ec2.create_security_group(
        GroupName=ctx.unique_name("sim2real-behav-sg-"),
        Description="sim2real RDS data-plane connectivity",
        VpcId=vpcs[0]["VpcId"],
        TagSpecifications=[{"ResourceType": "security-group", "Tags": _TAGS}],
    )["GroupId"]
    ctx.on_cleanup(lambda: _delete_sg_and_wait(ec2, sg_id, timeout_s=50.0) or _not_deleted(f"security group {sg_id}"))
    ec2.authorize_security_group_ingress(
        GroupId=sg_id,
        IpPermissions=[ctx.private_ingress(port)],
    )
    return ec2, sg_id


def _default_engine_version(rds, engine):
    """The engine's current default version. Derived, never pinned: the default moves."""
    versions = rds.describe_db_engine_versions(Engine=engine, DefaultOnly=True).get(
        "DBEngineVersions", [])
    assert versions, f"no default {engine!r} engine version is orderable in this region"
    return versions[0]["EngineVersion"]


def _orderable_class(rds, engine, version):
    """The smallest orderable instance class for (engine, version) in THIS region, paginated."""
    classes = set()
    for page in rds.get_paginator("describe_orderable_db_instance_options").paginate(
            Engine=engine, EngineVersion=version):
        for opt in page.get("OrderableDBInstanceOptions", []):
            classes.add(opt["DBInstanceClass"])
    for want in ("db.t4g.micro", "db.t3.micro", "db.t4g.small", "db.t3.small"):
        if want in classes:
            return want
    raise AssertionError(
        f"no small orderable instance class for {engine} {version}; offered {sorted(classes)!r}")


def _pg_connect_with_retry(host, port, *, budget_s=420.0):
    """A real postgres connection, retried while a just-available endpoint warms up. A missing
    driver or an endpoint that never accepts a connection is an AssertionError, never a skip."""
    import psycopg

    deadline = time.monotonic() + budget_s
    last = None
    while True:
        try:
            conn = psycopg.connect(host=host, port=int(port), user=_USER, password=_PASS,
                                    dbname=_DB, connect_timeout=30,
                                    cursor_factory=psycopg.ClientCursor)
            conn.autocommit = True
            return conn
        except Exception as exc:  # noqa: BLE001 — endpoint/SG warm-up, retried below
            last = exc
            if time.monotonic() >= deadline:
                raise AssertionError(
                    f"could not open a SQL connection to postgres at {host}:{port} within "
                    f"{budget_s}s: {last!r}"
                ) from last
            time.sleep(2)


def _rows(conn, statement):
    """Execute one statement; return its rows ([] when it produces no result set)."""
    cur = conn.cursor()
    try:
        cur.execute(statement)
        if cur.description is None:
            return []
        return [tuple(r) for r in cur.fetchall()]
    finally:
        cur.close()


def _copy(conn, statement, stream):
    """Drive one COPY over the connection's own socket via psycopg's cursor.copy.

    TO STDOUT drains the server's stream into *stream*; FROM STDIN feeds *stream* to the server.
    """
    cur = conn.cursor()
    try:
        with cur.copy(statement) as copy:
            if " TO STDOUT" in statement.upper():
                for block in copy:
                    stream.write(block)
            else:
                while chunk := stream.read(1 << 16):
                    copy.write(chunk)
    finally:
        cur.close()


def _payload():
    """Generate the COPY text payload in-process. No external artifact and no toolchain.

    Returns (lines, expected_sum, expected_null_count, expected_md5) where expected_md5 is what
    the ENGINE must compute with md5(string_agg(id::text || label || amount::text, ',' ORDER BY
    id)) -- so the assertion compares content the engine derived from stored bytes against content
    this process derived from the bytes it sent.
    """
    lines = []
    parts = []
    total = decimal.Decimal(0)
    nulls = 0
    for i in range(1, _ROWS + 1):
        amount = (decimal.Decimal(i) / decimal.Decimal(10000) + decimal.Decimal("1.0001")).quantize(
            decimal.Decimal("0.0001"))
        total += amount
        label = f"label-{i}"
        if i % 7 == 0:
            tag = "\\N"  # the text-format NULL sentinel, not the two-character string
            nulls += 1
        else:
            tag = f"t{i}"
        lines.append(f"{i}\t{label}\t{amount}\t{tag}")
        parts.append(f"{i}{label}{amount}")
    digest = hashlib.md5(",".join(parts).encode()).hexdigest()
    return lines, total, nulls, digest
# ===== end helpers =====


@tags("axis:rejection", "cap:c2", "cap:c3", "concern:data-plane", "concern:negative-classes",
      "dp:native", "net:private", "plane:data")
def run(ctx) -> None:
    """50,000 rows loaded with COPY ... FROM STDIN are stored byte-exact (engine md5) and survive a
    binary COPY round trip, while one malformed datum on line 25,000 aborts the whole copy with
    SQLSTATE 22P02 and leaves zero rows; the repaired payload then loads all 50,000."""
    import psycopg

    rds = ctx.client("rds")
    engine = "postgres"
    version = _default_engine_version(rds, engine)
    klass = _orderable_class(rds, engine, version)

    ec2, sg_id = _open_sg(ctx, 5432)
    inst_id = ctx.unique_name("sim2real-behav-inst-")
    subnet_group = _network_db_subnet_group(ctx, rds)
    rds.create_db_instance(
        DBInstanceIdentifier=inst_id, Engine=engine, EngineVersion=version,
        DBInstanceClass=klass, AllocatedStorage=20, MasterUsername=_USER,
        MasterUserPassword=_PASS, DBName=_DB, BackupRetentionPeriod=0,
        PubliclyAccessible=False, VpcSecurityGroupIds=[sg_id], DeletionProtection=False,
        Tags=_TAGS,
        DBSubnetGroupName=subnet_group,
    )
    # Failure-path net only; the verified teardown is inline in the finally below.
    ctx.on_cleanup(lambda: _delete_instance_and_wait(rds, inst_id, timeout_s=50.0) or _not_deleted(f"DB instance {inst_id}"))

    body_ok = False
    try:
        inst = _wait_instance_available(rds, inst_id)
        addr = inst["Endpoint"]["Address"]
        port = inst["Endpoint"]["Port"]
        addr_dial, port_dial = ctx.endpoint_host(addr, int(port))

        conn = _pg_connect_with_retry(addr_dial, port_dial)
        try:
            for table in (_GOOD, _BINARY, _BAD):
                _rows(conn, f"DROP TABLE IF EXISTS {table}")
                _rows(conn, f"CREATE TABLE {table} {_DDL}")

            lines, expected_sum, expected_nulls, expected_md5 = _payload()

            # ---------- 1. text COPY FROM STDIN, verified by content ----------
            _copy(conn, f"COPY {_GOOD} FROM STDIN WITH (FORMAT text)",
                  io.StringIO("\n".join(lines) + "\n"))

            count = _rows(conn, f"SELECT count(*) FROM {_GOOD}")
            assert count == [(_ROWS,)], (
                f"COPY FROM STDIN must have loaded exactly {_ROWS} rows; the engine counts "
                f"{count!r}"
            )
            digest = _rows(conn, f"SELECT md5(string_agg(id::text || label || amount::text, ',' "
                                 f"ORDER BY id)) FROM {_GOOD}")
            assert digest == [(expected_md5,)], (
                "the ENGINE's md5 over the stored rows must equal the md5 this process computed "
                f"over the bytes it sent -- a row count can be right while every value is wrong. "
                f"Expected [({expected_md5!r},)], engine reports {digest!r}"
            )
            got_sum = _rows(conn, f"SELECT sum(amount) FROM {_GOOD}")
            assert isinstance(got_sum[0][0], decimal.Decimal), (
                "NUMERIC(12,4) must round-trip as an exact decimal, not a float; sum(amount) came "
                f"back as {type(got_sum[0][0]).__name__} {got_sum[0][0]!r}"
            )
            assert got_sum[0][0] == expected_sum, (
                f"sum(amount) over the copied rows must be exactly {expected_sum}; the engine "
                f"reports {got_sum[0][0]!r} -- a float64 round trip of {_ROWS} four-decimal values "
                "cannot reproduce the exact sum"
            )
            nulls = _rows(conn, f"SELECT count(*) FROM {_GOOD} WHERE tag IS NULL")
            assert nulls == [(expected_nulls,)], (
                f"the {expected_nulls} rows whose tag was the text-format sentinel \\N must be "
                f"stored as SQL NULL, not as the two-character string; the engine counts {nulls!r} "
                "NULLs"
            )
            relsize = _rows(conn, f"SELECT pg_relation_size('{_GOOD}')")
            assert relsize[0][0] > 0, (
                f"pg_relation_size({_GOOD!r}) must be non-zero -- the bytes have to reach storage, "
                f"not just a response; the engine reports {relsize!r}"
            )

            # ---------- 2. binary COPY out and back in ----------
            out = io.BytesIO()
            _copy(conn, f"COPY (SELECT id, label, amount, tag FROM {_GOOD} ORDER BY id) TO STDOUT "
                        f"WITH (FORMAT binary)", out)
            binary = out.getvalue()
            assert binary.startswith(b"PGCOPY\n\xff\r\n\x00"), (
                "COPY TO STDOUT WITH (FORMAT binary) must emit the PostgreSQL binary-COPY "
                f"signature; the stream starts {binary[:16]!r}"
            )
            assert len(binary) > _ROWS * 8, (
                f"the binary stream must carry per-tuple field framing for {_ROWS} rows; it is "
                f"only {len(binary)} bytes"
            )
            _copy(conn, f"COPY {_BINARY} FROM STDIN WITH (FORMAT binary)", io.BytesIO(binary))
            binary_count = _rows(conn, f"SELECT count(*) FROM {_BINARY}")
            assert binary_count == [(_ROWS,)], (
                f"re-importing the binary stream must reproduce all {_ROWS} rows; the engine "
                f"counts {binary_count!r}"
            )
            binary_digest = _rows(
                conn, f"SELECT md5(string_agg(id::text || label || amount::text, ',' ORDER BY id)) "
                      f"FROM {_BINARY}")
            assert binary_digest == [(expected_md5,)], (
                "the text -> engine -> binary -> engine round trip must be lossless: the second "
                f"table's engine-computed md5 must equal the first's. Expected "
                f"[({expected_md5!r},)], engine reports {binary_digest!r}"
            )

            # ---------- 3. one malformed datum aborts the WHOLE copy ----------
            bad_lines = list(lines)
            fields = bad_lines[_BAD_LINE - 1].split("\t")
            fields[2] = "not-a-number"
            bad_lines[_BAD_LINE - 1] = "\t".join(fields)
            try:
                _copy(conn, f"COPY {_BAD} FROM STDIN WITH (FORMAT text)",
                      io.StringIO("\n".join(bad_lines) + "\n"))
            except psycopg.Error as exc:
                refusal = exc
            else:
                raise AssertionError(
                    f"the engine ACCEPTED a COPY stream whose line {_BAD_LINE} carries "
                    "'not-a-number' in a NUMERIC(12,4) column; real PostgreSQL refuses it"
                )
            assert refusal.sqlstate == "22P02", (
                "a malformed numeric datum inside COPY must be refused with SQLSTATE 22P02 "
                f"(invalid_text_representation); the engine raised {refusal.sqlstate!r}: "
                f"{str(refusal)[:200]!r}"
            )
            expected_context = (f'COPY {_BAD}, line {_BAD_LINE}, column amount: "not-a-number"')
            assert refusal.diag.context == expected_context, (
                "the ErrorResponse must report the offending line number and column, which only a "
                f"real COPY parser knows; expected context {expected_context!r} and the engine "
                f"sent {refusal.diag.context!r}"
            )
            bad_count = _rows(conn, f"SELECT count(*) FROM {_BAD}")
            assert bad_count == [(0,)], (
                f"COPY is ONE statement: the {_BAD_LINE - 1} valid rows that preceded the bad one "
                f"must NOT be present. The engine counts {bad_count!r} rows in {_BAD}, i.e. it "
                "committed the valid prefix -- the partial-load bug that looks like success"
            )

            # ---------- 4. positive control: the abort was about the datum ----------
            _copy(conn, f"COPY {_BAD} FROM STDIN WITH (FORMAT text)",
                  io.StringIO("\n".join(lines) + "\n"))
            control_count = _rows(conn, f"SELECT count(*) FROM {_BAD}")
            assert control_count == [(_ROWS,)], (
                f"the identical payload with line {_BAD_LINE} repaired must load all {_ROWS} rows "
                f"into the same table, proving the abort was about the datum and not about the "
                f"table or the COPY path; the engine counts {control_count!r}"
            )
            control_digest = _rows(
                conn, f"SELECT md5(string_agg(id::text || label || amount::text, ',' ORDER BY id)) "
                      f"FROM {_BAD}")
            assert control_digest == [(expected_md5,)], (
                "the repaired load must store the same content as the first one; expected "
                f"[({expected_md5!r},)], engine reports {control_digest!r}"
            )
        finally:
            try:
                conn.close()
            except Exception:  # noqa: BLE001 — best-effort session teardown
                pass
        body_ok = True
    finally:
        inst_gone = _delete_instance_and_wait(rds, inst_id)
        sg_gone = _delete_sg_and_wait(ec2, sg_id)
        if body_ok:
            assert inst_gone is True, (
                f"DB instance {inst_id} was not confirmed deleted within {_DELETE_TIMEOUT_S}s"
            )
            assert sg_gone is True, (
                f"security group {sg_id} was not confirmed deleted after the instance"
            )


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


def _delete_when_released(delete, busy_codes, gone_codes, timeout_s=1500.0, interval_s=15.0):
    """Delete a subnet group, retrying while a resource that is being deleted still uses it."""
    deadline = time.monotonic() + timeout_s
    while True:
        try:
            delete()
            return
        except ClientError as e:
            code = e.response["Error"]["Code"]
            if code in gone_codes:
                return
            if code not in busy_codes or time.monotonic() >= deadline:
                raise
        time.sleep(interval_s)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
