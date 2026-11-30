"""redshift-get-cluster-credentials-outside-the-requested-dbgroup-is-denied-at-the-sql-layer."""

from __future__ import annotations

import json
import secrets
import time


from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "redshift-get-cluster-credentials-outside-the-requested-dbgroup-is-denied-at-the-sql-layer"
GROUP = 'sql-rejection'
SERVICES = ['redshift']


_THROTTLE = (
    "Throttling",
    "ThrottlingException",
    "RequestLimitExceeded",
    "TooManyRequestsException",
    "SlowDown",
)

# Marks a failure of the target's data plane, as opposed to the test environment.
DATAPLANE_MARKER = "DATAPLANE_UNIMPLEMENTED"


def _code_of(exc):
    if isinstance(exc, ClientError):
        return exc.response["Error"]["Code"]
    return f"EXC:{type(exc).__name__}"


def _retrying(fn, attempts=6, delay_s=5.0):
    """Call *fn*, retrying only on API throttling, which is not a behavioral observation."""
    last = None
    for attempt in range(attempts):
        try:
            return fn()
        except ClientError as exc:
            if _code_of(exc) not in _THROTTLE:
                raise
            last = exc
            time.sleep(delay_s * (attempt + 1))
    raise last


def _budget_s(ctx, cap_s):
    """A poll's timeout: cap_s, bounded by the runner's remaining time less 5 s so the poll fails
    with its own message."""
    left = ctx.time_left()
    return cap_s if left is None else max(1.0, min(cap_s, left - 5.0))


def _budget_spent(ctx):
    """True when the runner's remaining time, not the wait's own deadline, ended a capped wait."""
    left = ctx.time_left()
    return left is not None and left <= 6.0


def _wait_until(probe, done, timeout_s, interval_s, what="condition", ctx=None):
    """Poll *probe* until *done* or the deadline (capped by the run's budget when *ctx* is given)."""
    if ctx is not None:
        timeout_s = _budget_s(ctx, timeout_s)
    deadline = time.monotonic() + timeout_s
    while True:
        observed = probe()
        if done(observed):
            return observed
        if time.monotonic() >= deadline:
            if ctx is not None and _budget_spent(ctx):
                raise TimeoutError(f"{what}: the run budget ended first; not graded")
            raise AssertionError(
                f"timed out after {timeout_s}s waiting for {what}; last observed={observed!r}"
            )
        time.sleep(interval_s)


NODE_TYPE_PREFERENCE = ("dc2.large", "ra3.large", "ra3.xlplus")
MASTER_USERNAME = "adminuser"
MASTER_PASSWORD = "S2r" + secrets.token_hex(12)
DB_NAME = "devdb"
_NOT_FOUND_CLUSTER = ("ClusterNotFound", "ClusterNotFoundFault")
_CLUSTER_DEADLINE_S = 900
_TERMINAL_STATEMENT = ("FINISHED", "FAILED", "ABORTED")
_STATEMENT_DEADLINE_S = 420

_REDSHIFT_TRUST = json.dumps({
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Principal": {"Service": "redshift.amazonaws.com"},
        "Action": "sts:AssumeRole",
    }],
})


def _node_type(rs, cluster_type="single-node"):
    """Cheapest orderable node type for *cluster_type* in this region."""
    available = []
    marker = None
    while True:
        kwargs = {"MaxRecords": 100}
        if marker:
            kwargs["Marker"] = marker
        resp = _retrying(lambda: rs.describe_orderable_cluster_options(**kwargs))
        for opt in resp.get("OrderableClusterOptions", []):
            if opt.get("ClusterType") != cluster_type:
                continue
            nt = opt.get("NodeType")
            if nt and nt not in available:
                available.append(nt)
        marker = resp.get("Marker")
        if not marker:
            break
    chosen = next((nt for nt in NODE_TYPE_PREFERENCE if nt in available), None)
    if chosen is None:
        if not available:
            raise AssertionError(f"no orderable {cluster_type} options in this region")
        chosen = sorted(available)[0]
    return chosen


def _cluster_params(rs, cluster_id, **overrides):
    params = dict(
        ClusterIdentifier=cluster_id,
        NodeType=_node_type(rs),
        MasterUsername=MASTER_USERNAME,
        MasterUserPassword=MASTER_PASSWORD,
        ClusterType="single-node",
        DBName=DB_NAME,
        PubliclyAccessible=False,
        Encrypted=True,
        AutomatedSnapshotRetentionPeriod=1,
    )
    params.update(overrides)
    return params


def _create_cluster(rs, cluster_id, **overrides):
    """CreateCluster, retrying boundedly while a just-created IAM role is not yet visible."""
    deadline = time.monotonic() + 180
    while True:
        try:
            return _retrying(lambda: rs.create_cluster(**_cluster_params(rs, cluster_id,
                                                                        **overrides)))
        except ClientError as exc:
            if _code_of(exc) not in ("InvalidIamRoleFault", "InvalidClusterState",
                                     "AccessDenied") or time.monotonic() >= deadline:
                raise
            time.sleep(2)


def _cluster_status(rs, cluster_id):
    try:
        resp = _retrying(lambda: rs.describe_clusters(ClusterIdentifier=cluster_id))
    except ClientError as exc:
        if _code_of(exc) in _NOT_FOUND_CLUSTER:
            return None
        raise
    clusters = resp.get("Clusters", [])
    return clusters[0]["ClusterStatus"] if clusters else None


def _wait_for_cluster_available(rs, cluster_id, timeout_s=_CLUSTER_DEADLINE_S, ctx=None):
    terminal = {
        "available",
        "incompatible-network",
        "incompatible-parameters",
        "incompatible-hsm",
        "insufficient-capacity",
        "hardware-failure",
        None,
    }
    status = _wait_until(
        lambda: _cluster_status(rs, cluster_id),
        lambda s: s in terminal,
        timeout_s=timeout_s,
        interval_s=2,
        what=f"cluster {cluster_id} to reach a terminal creation state",
        ctx=ctx,
    )
    assert status == "available", (
        f"cluster {cluster_id} reached terminal state {status!r}, expected 'available'"
    )
    return status


def _delete_cluster(rs, cluster_id):
    """Delete with no final snapshot; a cluster still 'creating' refuses deletion, so retry."""
    deadline = time.monotonic() + 300
    while True:
        try:
            rs.delete_cluster(ClusterIdentifier=cluster_id, SkipFinalClusterSnapshot=True)
            return
        except ClientError as exc:
            if _code_of(exc) in _NOT_FOUND_CLUSTER:
                return
            if _code_of(exc) != "InvalidClusterState" or time.monotonic() >= deadline:
                raise
        time.sleep(2)


def _wait_statement(rsd, statement_id, timeout_s=_STATEMENT_DEADLINE_S, ctx=None):
    return _wait_until(
        lambda: _retrying(lambda: rsd.describe_statement(Id=statement_id)),
        lambda d: d.get("Status") in _TERMINAL_STATEMENT,
        timeout_s=timeout_s,
        interval_s=1,
        what=f"statement {statement_id} to reach a terminal status",
        ctx=ctx,
    )


def _submit(rsd, cluster_id, sql):
    return _retrying(lambda: rsd.execute_statement(
        ClusterIdentifier=cluster_id, Database=DB_NAME, DbUser=MASTER_USERNAME, Sql=sql))["Id"]


def _describe_sql(rsd, cluster_id, sql, timeout_s=_STATEMENT_DEADLINE_S):
    """Submit *sql*, wait for terminal, return the DescribeStatement WITHOUT asserting."""
    return _wait_statement(rsd, _submit(rsd, cluster_id, sql), timeout_s=timeout_s)


def _run_sql(rsd, cluster_id, sql, timeout_s=_STATEMENT_DEADLINE_S, ctx=None):
    statement_id = _submit(rsd, cluster_id, sql)
    described = _wait_statement(rsd, statement_id, timeout_s=timeout_s, ctx=ctx)
    assert described["Status"] == "FINISHED", (
        f"{DATAPLANE_MARKER}: SQL {sql!r} did not FINISH: status={described['Status']!r} "
        f"error={described.get('Error')!r}"
    )
    return statement_id


def _select(rsd, cluster_id, sql, ctx=None):
    """Every row of a SELECT's result, paginated (GetStatementResult is token-paged)."""
    statement_id = _run_sql(rsd, cluster_id, sql, ctx=ctx)
    records, token = [], None
    while True:
        kwargs = {"Id": statement_id}
        if token:
            kwargs["NextToken"] = token
        resp = _retrying(lambda: rsd.get_statement_result(**kwargs))
        records.extend(resp.get("Records", []))
        token = resp.get("NextToken")
        if not token:
            break
    return records


def _cell(record, i):
    """The single scalar out of a Data API Field union cell, whatever member it used."""
    field = record[i]
    if field.get("isNull"):
        return None
    return next(iter(field.values()))


def _open_security_group(ctx, ec2, name, port, scenario, vpc_id):
    """A security group in *vpc_id* admitting only the in-VPC runner on TCP *port*, tagged at create."""
    sg_id = _retrying(lambda: ec2.create_security_group(
        GroupName=name, Description="sim2real redshift " + scenario, VpcId=vpc_id,
        TagSpecifications=[{"ResourceType": "security-group",
                            "Tags": [{"Key": "sim2real", "Value": scenario}]}]))["GroupId"]
    _retrying(lambda: ec2.authorize_security_group_ingress(
        GroupId=sg_id, IpPermissions=[ctx.private_ingress(port)]))
    return sg_id


def _delete_subnet_group_retry(rs, name):
    """The subnet group can only go once the cluster in it is gone, so retry in a bounded window."""
    deadline = time.monotonic() + 900
    while True:
        try:
            rs.delete_cluster_subnet_group(ClusterSubnetGroupName=name)
            return
        except ClientError as exc:
            if _code_of(exc) == "ClusterSubnetGroupNotFoundFault":
                return
            if _code_of(exc) != "InvalidClusterSubnetGroupStateFault":
                raise
            refusal = exc
        if time.monotonic() >= deadline:
            raise AssertionError(f"delete still refused at the teardown deadline: {refusal!r}")
        time.sleep(2)


def _delete_sg_retry(ec2, sg_id):
    """The SG can only go once the cluster using it is gone, so retry in a bounded window."""
    deadline = time.monotonic() + 600
    while True:
        try:
            ec2.delete_security_group(GroupId=sg_id)
            return
        except ClientError as exc:
            if _code_of(exc) == "InvalidGroup.NotFound":
                return
            if _code_of(exc) != "DependencyViolation" or time.monotonic() >= deadline:
                raise
        time.sleep(2)

_GROUP = "sim2real_behav_dbg_group"
_SCHEMA = "sim2real_behav_dbg_schema"
_TABLE = "guarded"
_IN_USER = "sim2real_behav_in_group"
_OUT_USER = "sim2real_behav_out_group"
_CONNECT_BUDGET_S = 240


def _pg_connect(host, port, user, password, dbname, ctx=None):
    """Open a Postgres-wire session, retrying only the connect.

    A new cluster accepts connections a little after it reports available.
    """
    import psycopg

    budget_s = _CONNECT_BUDGET_S if ctx is None else _budget_s(ctx, _CONNECT_BUDGET_S)
    deadline = time.monotonic() + budget_s
    last = None
    while True:
        try:
            conn = psycopg.connect(host=host, port=int(port), user=user, password=password,
                                    dbname=dbname, sslmode="require", connect_timeout=15,
                                    cursor_factory=psycopg.ClientCursor)
            conn.autocommit = True
            return conn
        except Exception as exc:  # noqa: BLE001 - connection warm-up, retried below
            last = exc
            if time.monotonic() >= deadline:
                if ctx is not None and _budget_spent(ctx):
                    raise TimeoutError(f"Postgres-wire session to {host}:{port}: the run budget ended first; not graded") from last
                raise AssertionError(
                    f"{DATAPLANE_MARKER}: could not open a Postgres-wire session to "
                    f"{host}:{port} as {user!r} within {budget_s}s: {last!r}"
                ) from last
            time.sleep(1)


def _drop_db_principal(rsd, cluster_id, statement):
    """Best-effort DROP of a cluster-local principal; AutoCreate'd db users persist."""
    try:
        _describe_sql(rsd, cluster_id, statement, timeout_s=120)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


@tags("axis:rejection", "cap:c3", "cap:c7", "concern:data-plane", "concern:negative-classes",
      "dp:native", "net:private", "plane:data")
def run(ctx) -> None:
    """A GetClusterCredentials db user outside the schema-owning group is refused SQLSTATE 42501
    by the database, an in-group user reads the table, and adding the membership restores access.
    """
    rs = ctx.client("redshift")
    rsd = ctx.client("redshift-data")
    ec2 = ctx.client("ec2")

    # Checked before any create so a missing driver never bills a cluster.
    import psycopg

    scenario = "rs-dbgroup"
    net = ctx.network()
    sg_id = _open_security_group(ctx, ec2, ctx.unique_name("sim2real-behav-sg-"), 5439, scenario,
                                 net.vpc_id)
    ctx.on_cleanup(lambda: _delete_sg_retry(ec2, sg_id))
    subnet_group = ctx.unique_name("sim2real-behav-rs-subg-")
    _retrying(lambda: rs.create_cluster_subnet_group(
        ClusterSubnetGroupName=subnet_group, Description="sim2real redshift " + scenario,
        SubnetIds=net.private_subnet_ids, Tags=[{"Key": "sim2real", "Value": scenario}]))
    ctx.on_cleanup(lambda: _delete_subnet_group_retry(rs, subnet_group))

    cluster_id = ctx.unique_name("sim2real-behav-rs-dbgroup-")
    ctx.on_cleanup(lambda: _delete_cluster(rs, cluster_id))
    _create_cluster(rs, cluster_id, PubliclyAccessible=False, VpcSecurityGroupIds=[sg_id],
                    ClusterSubnetGroupName=subnet_group,
                    Tags=[{"Key": "sim2real", "Value": scenario}])
    _wait_for_cluster_available(rs, cluster_id, ctx=ctx)
    cluster = _retrying(lambda: rs.describe_clusters(ClusterIdentifier=cluster_id))["Clusters"][0]
    endpoint = cluster["Endpoint"]
    assert endpoint.get("Address"), f"an available cluster must publish an endpoint: {cluster!r}"
    endpoint_address_dial, endpoint_port_dial = ctx.endpoint_host(endpoint["Address"], int(endpoint["Port"]))

    # Setup as the cluster admin user over the Data API.
    ctx.on_cleanup(lambda: _drop_db_principal(rsd, cluster_id, f"DROP GROUP {_GROUP}"))
    _run_sql(rsd, cluster_id, f"CREATE GROUP {_GROUP}", ctx=ctx)
    ctx.on_cleanup(lambda: _drop_db_principal(
        rsd, cluster_id, f"DROP SCHEMA IF EXISTS {_SCHEMA} CASCADE"))
    _run_sql(rsd, cluster_id, f"CREATE SCHEMA {_SCHEMA}", ctx=ctx)
    _run_sql(rsd, cluster_id, f"CREATE TABLE {_SCHEMA}.{_TABLE} (id INT, v VARCHAR(16))", ctx=ctx)
    _run_sql(rsd, cluster_id, f"INSERT INTO {_SCHEMA}.{_TABLE} VALUES (1, 'seed')", ctx=ctx)
    _run_sql(rsd, cluster_id, f"GRANT USAGE ON SCHEMA {_SCHEMA} TO GROUP {_GROUP}", ctx=ctx)
    _run_sql(rsd, cluster_id, f"GRANT SELECT ON {_SCHEMA}.{_TABLE} TO GROUP {_GROUP}", ctx=ctx)

    def _credentials(db_user, groups):
        kwargs = dict(DbUser=db_user, DbName=DB_NAME, ClusterIdentifier=cluster_id,
                      AutoCreate=True, DurationSeconds=900)
        if groups:
            kwargs["DbGroups"] = groups
        creds = _retrying(lambda: rs.get_cluster_credentials(**kwargs))
        # AutoCreate creates a cluster-local principal; register its teardown immediately.
        ctx.on_cleanup(lambda: _drop_db_principal(
            rsd, cluster_id, f'DROP USER IF EXISTS "{creds["DbUser"]}"'))
        return creds

    in_creds = _credentials(_IN_USER, [_GROUP])
    out_creds = _credentials(_OUT_USER, None)
    assert in_creds["DbUser"] != out_creds["DbUser"], (
        f"the two credentials must name two different db users, got {in_creds['DbUser']!r} and "
        f"{out_creds['DbUser']!r}"
    )
    assert in_creds["DbPassword"] != out_creds["DbPassword"], (
        "two GetClusterCredentials calls must mint distinct passwords"
    )

    # Positive control first, also a propagation barrier: the refusal below cannot be an
    # un-landed GRANT.
    in_conn = _pg_connect(endpoint_address_dial, endpoint_port_dial, in_creds["DbUser"],
                          in_creds["DbPassword"], DB_NAME, ctx=ctx)
    try:
        cursor = in_conn.cursor()
        cursor.execute(f"SELECT id, v FROM {_SCHEMA}.{_TABLE} ORDER BY id")
        in_group_rows = cursor.fetchall()
    finally:
        in_conn.close()
    assert in_group_rows == [(1, "seed")], (
        f"{DATAPLANE_MARKER}: a temporary credential issued for a db user IN the granted group "
        f"must read the seeded row, got {in_group_rows!r}"
    )

    out_conn = _pg_connect(endpoint_address_dial, endpoint_port_dial, out_creds["DbUser"],
                           out_creds["DbPassword"], DB_NAME, ctx=ctx)
    # Authentication succeeded, so what follows is an authorization result.
    assert not out_conn.closed, (
        f"the out-of-group credential must AUTHENTICATE (the refusal under test is the SQL "
        f"layer's, not the login's); connection reports closed={out_conn.closed!r}"
    )
    denial = None
    try:
        cursor = out_conn.cursor()
        try:
            cursor.execute(f"SELECT id, v FROM {_SCHEMA}.{_TABLE} ORDER BY id")
            leaked = cursor.fetchall()
        except psycopg.Error as exc:
            denial = exc
        else:
            raise AssertionError(
                f"a db user outside the granted group SELECTed the guarded table and got "
                f"{leaked!r} — GetClusterCredentials' DbGroups scoping is not enforced by the "
                f"database"
            )
    finally:
        out_conn.close()

    # The server's full error line: psycopg's str() carries the message without its severity. The
    # non-localized severity is absent from servers older than PostgreSQL 9.6, Redshift's lineage.
    severity = denial.diag.severity_nonlocalized or denial.diag.severity
    error_line = f"{severity}:  {str(denial).strip()}"
    assert denial.sqlstate == "42501", (
        f"the refusal must be SQLSTATE 42501 (insufficient_privilege), got {denial.sqlstate!r}: "
        f"{error_line!r}"
    )
    assert error_line == f"ERROR:  permission denied for schema {_SCHEMA}", (
        f"the refusal must name the schema the user was not granted USAGE on, got "
        f"{error_line!r}"
    )

    # Restore: granting the membership makes the identical read succeed.
    # ALTER GROUP needs pg_user.usename, which GetClusterCredentials' DbUser need not equal.
    autocreated = _select(
        rsd, cluster_id, f"SELECT usename FROM pg_user WHERE usename ILIKE '%{_OUT_USER}%'",
        ctx=ctx,
    )
    assert len(autocreated) == 1, (
        f"expected exactly one autocreated db user matching {_OUT_USER!r} in pg_user, got "
        f"{autocreated!r}"
    )
    out_db_role = _cell(autocreated[0], 0)
    _run_sql(rsd, cluster_id, f'ALTER GROUP {_GROUP} ADD USER "{out_db_role}"', ctx=ctx)

    def _read_out_group_table():
        conn = _pg_connect(endpoint_address_dial, endpoint_port_dial, out_creds["DbUser"],
                           out_creds["DbPassword"], DB_NAME, ctx=ctx)
        try:
            cursor = conn.cursor()
            try:
                cursor.execute(f"SELECT id, v FROM {_SCHEMA}.{_TABLE} ORDER BY id")
            except psycopg.Error as exc:
                return exc
            return cursor.fetchall()
        finally:
            conn.close()

    restored = _wait_until(
        _read_out_group_table,
        lambda r: r == [(1, "seed")],
        timeout_s=60,
        interval_s=1,
        what=f"{_GROUP} membership to propagate to the SQL layer",
        ctx=ctx,
    )
    assert restored == [(1, "seed")], (
        f"after granting {_GROUP} membership, the identical SELECT that was just denied must now "
        f"succeed, got {restored!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
