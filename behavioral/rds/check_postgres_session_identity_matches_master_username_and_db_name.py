"""postgres-session-identity-matches-master-username-and-db-name."""

from __future__ import annotations

import ipaddress
import secrets
import string
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "postgres-session-identity-matches-master-username-and-db-name"
GROUP = "connection-semantics"
SERVICES = ['rds']

_MASTER = "sim2real"
_DB = "connsem"
_TAGS = [
    {"Key": "sim2real", "Value": "postgres-session-identity-matches-master-username-and-db-name"},
    {"Key": "sim2real:managed", "Value": "true"},
    {"Key": "sim2real:prefix", "Value": "sim2real-behav"},
]


def _poll_until(probe, pred, *, timeout_s, interval_s, description):
    """probe() until pred(value); RAISE at the deadline naming the last value seen."""
    deadline = time.monotonic() + timeout_s
    while True:
        last = probe()
        if pred(last):
            return last
        if time.monotonic() >= deadline:
            raise AssertionError(f"{description} not observed within {timeout_s}s; last {last!r}")
        time.sleep(interval_s)


def _retrying_delete(undo, *not_found, timeout_s=900.0, what=""):
    """undo() until it succeeds or answers a not-found code; a dependency still held is retried
    to the deadline and then RAISED, every other error raises at once (a failed delete raises)."""
    deadline = time.monotonic() + timeout_s
    while True:
        try:
            undo()
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code in not_found:
                return
            if code not in _RETRYABLE or time.monotonic() >= deadline:
                raise
        time.sleep(15)


_RETRYABLE = ("DependencyViolation", "InvalidDBInstanceState", "InvalidDBSubnetGroupStateFault",
              "InvalidDBParameterGroupState")


def _password():
    """A fresh random admin password per run: letters and digits only (RDS refuses / @ \" ')."""
    alphabet = string.ascii_letters + string.digits
    return "S2r" + "".join(secrets.choice(alphabet) for _ in range(25))


def _instance(rds, inst_id):
    try:
        return rds.describe_db_instances(DBInstanceIdentifier=inst_id)["DBInstances"][0]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "DBInstanceNotFound":
            return None
        raise


def _delete_instance(rds, inst_id):
    _retrying_delete(
        lambda: rds.delete_db_instance(DBInstanceIdentifier=inst_id, SkipFinalSnapshot=True,
                                       DeleteAutomatedBackups=True),
        "DBInstanceNotFound", timeout_s=1200.0, what=f"db instance {inst_id}")
    _poll_until(lambda: _instance(rds, inst_id), lambda i: i is None, timeout_s=1800,
                interval_s=15, description=f"db instance {inst_id} gone")


def _default_version(rds, engine):
    """The region's default engine version and its parameter-group family."""
    versions = rds.describe_db_engine_versions(Engine=engine, DefaultOnly=True)["DBEngineVersions"]
    assert versions, f"no default {engine!r} engine version is offered in {rds.meta.region_name}"
    return versions[0]["EngineVersion"], versions[0]["DBParameterGroupFamily"]


def _small_class(rds, engine, version):
    """The smallest burstable class orderable for this engine version."""
    for want in ("db.t4g.micro", "db.t3.micro"):
        options = rds.describe_orderable_db_instance_options(
            Engine=engine, EngineVersion=version, DBInstanceClass=want, MaxRecords=20,
        )["OrderableDBInstanceOptions"]
        if options:
            return want
    raise AssertionError(f"neither db.t4g.micro nor db.t3.micro is orderable for {engine} {version}")


def _placement(ctx, port):
    """A security group admitting only the in-VPC runner's group on ``port`` and a DB subnet
    group over the shared network's private subnets; the check never modifies the network."""
    net = ctx.network()
    ec2 = ctx.client("ec2")
    rds = ctx.client("rds")
    sg_id = ec2.create_security_group(
        GroupName=ctx.unique_name("sim2real-behav-sg-"), Description="sim2real rds connection",
        VpcId=net.vpc_id, TagSpecifications=[{"ResourceType": "security-group", "Tags": _TAGS}],
    )["GroupId"]
    ctx.on_cleanup(lambda: _retrying_delete(
        lambda: ec2.delete_security_group(GroupId=sg_id), "InvalidGroup.NotFound",
        what=f"security group {sg_id}"))
    ec2.authorize_security_group_ingress(GroupId=sg_id, IpPermissions=[ctx.private_ingress(port)])
    group = ctx.unique_name("sim2real-behav-subnets-")
    rds.create_db_subnet_group(DBSubnetGroupName=group, DBSubnetGroupDescription="sim2real rds",
                               SubnetIds=net.private_subnet_ids, Tags=_TAGS)
    ctx.on_cleanup(lambda: _retrying_delete(
        lambda: rds.delete_db_subnet_group(DBSubnetGroupName=group), "DBSubnetGroupNotFoundFault",
        what=f"db subnet group {group}"))
    return group, sg_id


def _create_instance(ctx, rds, *, engine, version, password, subnet_group, sg_id, **extra):
    """A single-AZ, no-backup instance with no public address; teardown registered before any
    assertion; returns the instance once DescribeDBInstances reports it available."""
    inst_id = ctx.unique_name("sim2real-behav-conn-")
    kwargs = dict(
        DBInstanceIdentifier=inst_id, Engine=engine, EngineVersion=version,
        DBInstanceClass=_small_class(rds, engine, version), AllocatedStorage=20,
        MasterUsername=_MASTER, DBName=_DB, DBSubnetGroupName=subnet_group,
        VpcSecurityGroupIds=[sg_id], BackupRetentionPeriod=0, MultiAZ=False,
        PubliclyAccessible=False, DeletionProtection=False, Tags=_TAGS,
    )
    if password is not None:
        kwargs["MasterUserPassword"] = password
    kwargs.update(extra)
    rds.create_db_instance(**kwargs)
    ctx.on_cleanup(lambda: _delete_instance(rds, inst_id))
    inst = _poll_until(lambda: _instance(rds, inst_id),
                       lambda i: i is not None and i.get("DBInstanceStatus") == "available",
                       timeout_s=1800, interval_s=15, description=f"db instance {inst_id} available")
    return inst


def _client_address(ip):
    """Whether ``ip`` is an IP address: the connecting client a refusal names."""
    try:
        ipaddress.ip_address(ip)
    except ValueError:
        return False
    return True


def _pg(host, port, password, *, sslmode, dbname=_DB, user=None, application_name="sim2real"):
    import psycopg

    return psycopg.connect(host=host, port=port, user=user or _MASTER, password=password,
                           dbname=dbname, sslmode=sslmode, connect_timeout=20,
                           application_name=application_name, autocommit=True)


def _pg_first(host, port, password, *, sslmode, user=None, dbname=_DB):
    """The first login after 'available', retried only while the listener is not yet answering
    (no server FATAL in the error); a refusal the server itself sent fails at once."""
    import psycopg

    deadline = time.monotonic() + 180
    while True:
        try:
            return _pg(host, port, password, sslmode=sslmode, user=user, dbname=dbname)
        except psycopg.OperationalError as exc:
            if "FATAL" in str(exc) or time.monotonic() >= deadline:
                raise
        time.sleep(2)


def _rows(conn, sql, params=None):
    with conn.cursor() as cur:
        cur.execute(sql, params)
        return [tuple(r) for r in cur.fetchall()] if cur.description else []


def _pg_refusal(connect):
    """The server's FATAL message for a login libpq reports refused. libpq surfaces no SQLSTATE
    for a startup-time refusal (psycopg's ``sqlstate`` is None), so the code is read with pg8000.
    An unexpected admission raises, naming the session it opened."""
    import psycopg

    try:
        conn = connect()
    except psycopg.OperationalError as exc:
        text = str(exc)
        marker = "FATAL:  "
        at = text.rfind(marker)
        message = text[at + len(marker):].strip() if at >= 0 else f"<no server FATAL in {text!r}>"
        return message
    try:
        own = _rows(conn, "SELECT current_user, current_database(), "
                          "(SELECT ssl FROM pg_stat_ssl WHERE pid = pg_backend_pid())")
    finally:
        conn.close()
    raise AssertionError(f"expected the login to be refused, but it was admitted: {own!r}")


def _pg8000_refusal(host, port, password, *, tls, dbname=_DB):
    """``(SQLSTATE, message)`` from the ErrorResponse a second stock driver (pg8000) receives for
    the same refused login; ``tls`` wraps the startup in TLS without verifying the certificate."""
    import ssl

    import pg8000

    context = None
    if tls:
        context = ssl.create_default_context()
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
    try:
        conn = pg8000.connect(user=_MASTER, host=host, port=port, password=password,
                              database=dbname, ssl_context=context, timeout=20)
    except pg8000.DatabaseError as exc:
        fields = exc.args[0] if exc.args and isinstance(exc.args[0], dict) else {}
        return fields.get("C"), fields.get("M")
    conn.close()
    raise AssertionError("expected pg8000's login to be refused, but it was admitted")


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:native", "net:private", "plane:control", "plane:data")
def run(ctx) -> None:
    """A login lands in the admin user name and DBName given at creation: current_user,
    session_user and current_database() equal them, and the role owns the database and is an
    rds_superuser member, not a superuser.
    """
    user, dbname = ctx.unique_name("u"), ctx.unique_name("d")
    rds = ctx.client("rds")
    version, _family = _default_version(rds, "postgres")
    password = _password()
    subnet_group, sg_id = _placement(ctx, 5432)
    inst = _create_instance(ctx, rds, engine="postgres", version=version, password=password,
                            subnet_group=subnet_group, sg_id=sg_id, MasterUsername=user,
                            DBName=dbname)
    assert (inst.get("MasterUsername"), inst.get("DBName")) == (user, dbname), (
        f"DescribeDBInstances must report the requested MasterUsername/DBName "
        f"{(user, dbname)!r}; got {(inst.get('MasterUsername'), inst.get('DBName'))!r}")
    host, port = ctx.endpoint_host(inst["Endpoint"]["Address"], int(inst["Endpoint"]["Port"]))

    conn = _pg_first(host, port, password, sslmode="require", user=user, dbname=dbname)
    try:
        who = _rows(conn, "SELECT current_user, session_user, current_database()")
        assert who == [(inst["MasterUsername"], inst["MasterUsername"], inst["DBName"])], (
            f"the session must run as the MasterUsername in the DBName; got {who!r}")
        owner = _rows(conn, "SELECT pg_get_userbyid(datdba) FROM pg_database "
                            "WHERE datname = current_database()")
        assert owner == [(inst["MasterUsername"],)], (
            f"the DBName database must be owned by the master user; got {owner!r}")
        role = _rows(conn, "SELECT rolsuper, pg_has_role(current_user, 'rds_superuser', 'MEMBER') "
                           "FROM pg_roles WHERE rolname = current_user")
        assert role == [(False, True)], (
            f"the master user must be an rds_superuser member and not a superuser; got {role!r}")
    finally:
        conn.close()


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
