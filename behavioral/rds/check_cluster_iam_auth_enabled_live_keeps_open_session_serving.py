"""cluster-iam-auth-enabled-live-keeps-open-session-serving."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'cluster-iam-auth-enabled-live-keeps-open-session-serving'
GROUP = 'cluster-modify'
SERVICES = ['rds']

_TAG = [{"Key": "sim2real", "Value": "iam-auth-live"}]
_PORT = 5432
_ADMIN = "liveadmin"
_TOKEN_USER = "tokenreader"
_CLASS = "db.t4g.medium"


def _teardown(undo, *not_found: str):
    """A cleanup that raises unless ``undo`` succeeds or answers one of ``not_found``."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _left(ctx, reserve: float = 60.0) -> float:
    left = ctx.time_left()
    left = 1700.0 if left is None else left
    return max(5.0, left - reserve)


def _poll(ctx, read, done, what: str, cap: float = 1200.0):
    """Read until ``done(value)``; back off from 2 s to 20 s and raise at the deadline."""
    deadline = time.monotonic() + min(cap, _left(ctx))
    pause, value = 2.0, None
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} never held; last read {value!r}")
        time.sleep(pause)
        pause = min(20.0, pause * 1.5)


def _absent(fn, code: str):
    """True once ``fn`` is refused with ``code``; any other refusal raises."""
    def read() -> bool:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] == code:
                return True
            raise
        return False
    return read


def _delete_with_retry(ctx, fn, not_found: str) -> None:
    """Delete, waiting out DependencyViolation while the instance's interfaces detach."""
    pause = 2.0
    for attempt in range(10):
        try:
            fn()
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == not_found:
                return
            if code != "DependencyViolation" or attempt == 9 or _left(ctx, 30.0) <= 5.0:
                raise
        time.sleep(pause)
        pause = min(40.0, pause * 2)


def _drop_instance(ctx, rds, ident: str) -> None:
    try:
        rds.delete_db_instance(DBInstanceIdentifier=ident, SkipFinalSnapshot=True, DeleteAutomatedBackups=True)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "DBInstanceNotFound":
            raise
    _poll(ctx, _absent(lambda: rds.describe_db_instances(DBInstanceIdentifier=ident), "DBInstanceNotFound"),
          bool, f"deleted instance {ident} disappearing")


def _drop_cluster(ctx, rds, ident: str) -> None:
    try:
        rds.delete_db_cluster(DBClusterIdentifier=ident, SkipFinalSnapshot=True)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "DBClusterNotFoundFault":
            raise
    _poll(ctx, _absent(lambda: rds.describe_db_clusters(DBClusterIdentifier=ident), "DBClusterNotFoundFault"),
          bool, f"deleted cluster {ident} disappearing")


def _open(host: str, port: int, user: str, password: str):
    """A TLS session that does not verify the server, as the database protocols are driven here."""
    import psycopg

    return psycopg.connect(host=host, port=port, user=user, password=password, dbname="postgres",
                           sslmode="require", connect_timeout=30, autocommit=True)


def _fatal(exc) -> tuple[str, str] | None:
    """The (severity, message) of the server's FATAL line in a refused login, else None."""
    for line in str(exc).splitlines():
        _, sep, rest = line.partition("FATAL:")
        if sep:
            return "FATAL", rest.strip()
    return None


def _one(conn, sql: str):
    cur = conn.cursor()
    try:
        cur.execute(sql)
        return cur.fetchone()
    finally:
        cur.close()


def _login_refusal(connect) -> tuple[str, str]:
    """The (SQLSTATE, message) a login is refused with; an admitted login raises."""
    import psycopg

    try:
        conn = connect()
    except psycopg.OperationalError as exc:
        refused = _fatal(exc)
        if refused is None:
            raise
        return refused
    conn.close()
    raise AssertionError("expected the login to be refused, but it was admitted")


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:native",
      "net:private", "plane:data")
def run(ctx) -> None:
    """Turning on IAM database authentication with ApplyImmediately keeps a session opened before
    the change serving on the same backend and server start, and only then admits a token login.

    Reference: https://docs.aws.amazon.com/AmazonRDS/latest/AuroraUserGuide/Aurora.Modifying.html
    """
    rds = ctx.client("rds")
    ec2 = ctx.client("ec2")
    net = ctx.network(private=True)

    sg = ec2.create_security_group(
        GroupName=ctx.unique_name("sim2real-iamlive-sg-"), Description="sim2real iam auth live",
        VpcId=net.vpc_id, TagSpecifications=[{"ResourceType": "security-group", "Tags": _TAG}],
    )["GroupId"]
    ctx.on_cleanup(lambda: _delete_with_retry(ctx, lambda: ec2.delete_security_group(GroupId=sg),
                                              "InvalidGroup.NotFound"))
    ec2.authorize_security_group_ingress(GroupId=sg, IpPermissions=[ctx.private_ingress(_PORT)])

    group = ctx.unique_name("sim2real-iamlive-sn-")
    rds.create_db_subnet_group(DBSubnetGroupName=group, DBSubnetGroupDescription="sim2real iam auth live",
                               SubnetIds=net.private_subnet_ids, Tags=_TAG)
    ctx.on_cleanup(_teardown(lambda: rds.delete_db_subnet_group(DBSubnetGroupName=group),
                             "DBSubnetGroupNotFoundFault"))

    cluster = ctx.unique_name("sim2real-iamlive-")
    password = "Live-" + ctx.unique_name("p")[-20:]
    rds.create_db_cluster(
        DBClusterIdentifier=cluster, Engine="aurora-postgresql", MasterUsername=_ADMIN,
        MasterUserPassword=password, DBSubnetGroupName=group, VpcSecurityGroupIds=[sg],
        Port=_PORT, Tags=_TAG,
    )
    ctx.on_cleanup(lambda: _drop_cluster(ctx, rds, cluster))
    made = _poll(ctx, lambda: rds.describe_db_clusters(DBClusterIdentifier=cluster)["DBClusters"][0],
                 lambda c: c["Status"] == "available", f"cluster {cluster} reaching available")
    assert made["IAMDatabaseAuthenticationEnabled"] is False, "a new cluster already has IAM auth on"

    instance = cluster + "-w"
    rds.create_db_instance(
        DBInstanceIdentifier=instance, DBClusterIdentifier=cluster, Engine="aurora-postgresql",
        DBInstanceClass=_CLASS, PubliclyAccessible=False, Tags=_TAG,
    )
    ctx.on_cleanup(lambda: _drop_instance(ctx, rds, instance))
    _poll(ctx, lambda: rds.describe_db_instances(DBInstanceIdentifier=instance)["DBInstances"][0],
          lambda i: i["DBInstanceStatus"] == "available", f"instance {instance} reaching available")

    endpoint = rds.describe_db_clusters(DBClusterIdentifier=cluster)["DBClusters"][0]
    address, port = endpoint["Endpoint"], int(endpoint["Port"])
    host, dial_port = ctx.endpoint_host(address, port)

    def admin_login():
        import psycopg

        try:
            return _open(host, dial_port, _ADMIN, password)
        except psycopg.OperationalError as exc:
            if _fatal(exc) is not None:
                raise
            return None

    session = _poll(ctx, admin_login, lambda c: c is not None, "the writer accepting a password login", cap=300.0)
    ctx.on_cleanup(session.close)
    cur = session.cursor()
    cur.execute(f"CREATE USER {_TOKEN_USER}")
    cur.execute(f"GRANT rds_iam TO {_TOKEN_USER}")
    cur.close()
    pid_before, started_before = _one(session, "SELECT pg_backend_pid(), pg_postmaster_start_time()")

    def token():
        return rds.generate_db_auth_token(DBHostname=address, Port=port, DBUsername=_TOKEN_USER, Region=ctx.region)

    early = _login_refusal(lambda: _open(host, dial_port, _TOKEN_USER, token()))
    assert early == ("FATAL", f'password authentication failed for user "{_TOKEN_USER}"'), (
        f"a token login before IAM auth was enabled gave {early!r}"
    )

    rds.modify_db_cluster(DBClusterIdentifier=cluster, EnableIAMDatabaseAuthentication=True, ApplyImmediately=True)
    applied = _poll(ctx, lambda: rds.describe_db_clusters(DBClusterIdentifier=cluster)["DBClusters"][0],
                    lambda c: c["Status"] == "available" and c["IAMDatabaseAuthenticationEnabled"] is True
                    and not c.get("PendingModifiedValues"),
                    "the cluster reporting IAM auth applied")
    assert applied["Endpoint"] == address, "enabling IAM auth moved the writer endpoint"

    pid_after, started_after = _one(session, "SELECT pg_backend_pid(), pg_postmaster_start_time()")
    assert pid_after == pid_before, f"the open session now runs on backend {pid_after!r}, not {pid_before!r}"
    assert started_after == started_before, (
        f"the server restarted across the change: start time {started_before!r} -> {started_after!r}"
    )

    import psycopg

    admitted, last = None, None
    pause = 2.0
    for _ in range(10):  # a newly enabled cluster can refuse tokens for a short while
        try:
            admitted = _open(host, dial_port, _TOKEN_USER, token())
            break
        except psycopg.OperationalError as exc:
            last = _fatal(exc)
            if last is None or "authentication failed for user" not in last[1] or _left(ctx, 120.0) <= 5.0:
                raise
        time.sleep(pause)
        pause = min(20.0, pause * 1.6)
    assert admitted is not None, f"a token login was still refused after IAM auth was applied: {last!r}"
    try:
        who = _one(admitted, "SELECT current_user")
    finally:
        admitted.close()
    assert tuple(who) == (_TOKEN_USER,), f"the token login runs as {who!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
