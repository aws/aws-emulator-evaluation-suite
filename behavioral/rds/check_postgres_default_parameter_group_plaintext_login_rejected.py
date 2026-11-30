"""postgres-default-parameter-group-plaintext-login-rejected."""

from __future__ import annotations

import secrets
import string
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "postgres-default-parameter-group-plaintext-login-rejected"
GROUP = "tls-enforcement"
SERVICES = ['rds']

_MASTER = "sim2real"
_DB = "connsem"
_TAGS = [
    {"Key": "sim2real", "Value": "postgres-default-parameter-group-plaintext-login-rejected"},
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
    """A fresh random admin-user password per run: letters and digits only (RDS refuses / @ \" ')."""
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
    """A security group admitting only the check's in-VPC client group on ``port`` and a DB subnet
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

    context = False  # pg8000 >= 1.30: False is plaintext; None would negotiate TLS
    if tls:
        context = ssl.create_default_context()
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
    try:
        conn = pg8000.connect(user=_MASTER, host=host, port=port, password=password,
                              database=dbname, ssl_context=context, timeout=20)
    except pg8000.Error as exc:  # a startup refusal arrives as InterfaceError or DatabaseError
        fields = exc.args[0] if exc.args and isinstance(exc.args[0], dict) else {}
        return fields.get("C"), fields.get("M")
    conn.close()
    raise AssertionError("expected pg8000's login to be refused, but it was admitted")


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:native", "net:private", "plane:data")
def run(ctx) -> None:
    """On PostgreSQL 15 and later the default group's rds.force_ssl=1 refuses a sslmode=disable
    login with the 'no encryption' FATAL naming the client address; TLS is admitted.
    Reference: https://docs.aws.amazon.com/AmazonRDS/latest/UserGuide/PostgreSQL.Concepts.General.SSL.html
    """
    rds = ctx.client("rds")
    version, family = _default_version(rds, "postgres")
    major = int(version.split(".")[0])
    # Part of the claim, not a capability probe: the instance a customer gets by naming no version
    # runs PostgreSQL 15 or later, so its default group enforces TLS. A default below 15 on any
    # target is itself a divergence from what this check pins.
    assert major >= 15, (
        f"the claim holds for PostgreSQL 15+; the region's default version is {version!r}")
    password = _password()
    subnet_group, sg_id = _placement(ctx, 5432)
    inst = _create_instance(ctx, rds, engine="postgres", version=version, password=password,
                            subnet_group=subnet_group, sg_id=sg_id)
    groups = [g["DBParameterGroupName"] for g in inst.get("DBParameterGroups", [])]
    assert groups == [f"default.{family}"], (
        f"the instance must run on the default parameter group default.{family}; got {groups!r}")
    host, port = ctx.endpoint_host(inst["Endpoint"]["Address"], int(inst["Endpoint"]["Port"]))

    tls = _pg_first(host, port, password, sslmode="require")
    try:
        own = _rows(tls, "SELECT ssl FROM pg_stat_ssl WHERE pid = pg_backend_pid()")
        assert own == [(True,)], f"the sslmode=require session must be encrypted; got {own!r}"

        marker = ctx.unique_name("sim2real-plain-")
        message = _pg_refusal(
            lambda: _pg(host, port, password, sslmode="disable", application_name=marker))
        prefix = 'no pg_hba.conf entry for host "'
        client = message[len(prefix):].split('"', 1)[0] if message.startswith(prefix) else ""
        expected = f'{prefix}{client}", user "{_MASTER}", database "{_DB}", no encryption'
        assert message == expected, (
            f"a plaintext libpq login must be refused by pg_hba for want of encryption; got "
            f"{message!r}")
        error = _pg8000_refusal(host, port, password, tls=False)
        assert error == ("28000", expected), (
            f"a plaintext pg8000 login must be refused with ('28000', {expected!r}); got {error!r}")

        stray = _rows(tls, "SELECT count(*) FROM pg_stat_activity WHERE application_name = %s",
                      (marker,))
        assert stray == [(0,)], f"the refused login must leave no backend; found {stray!r}"
        assert _rows(tls, "SELECT 1") == [(1,)], "the TLS session must still execute SQL"
    finally:
        tls.close()


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
