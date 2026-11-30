"""switching-to-managed-master-password-rejects-the-previous-password."""

from __future__ import annotations

import secrets
import string
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "switching-to-managed-master-password-rejects-the-previous-password"
GROUP = "authentication"
SERVICES = ['rds', 'secretsmanager']

_MASTER = "sim2real"
_DB = "connsem"
_TAGS = [
    {"Key": "sim2real", "Value": "switching-to-managed-master-password-rejects-the-previous-password"},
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


def _my(host, port, password, *, tls, database=_DB, user=None):
    import pymysql

    kwargs = dict(host=host, port=port, user=user or _MASTER, password=password,
                  database=database, connect_timeout=20, autocommit=True)
    if tls:
        # TLS required, certificate unverified: the claim is encryption on the wire, which
        # libpq's sslmode=require also grades without a CA bundle.
        kwargs["ssl"] = {"check_hostname": False, "verify_mode": "none"}
    else:
        kwargs["ssl_disabled"] = True
    return pymysql.connect(**kwargs)


def _my_first(host, port, password, *, tls, user=None):
    """The first login after 'available', retried only while the listener is not yet answering
    (a socket-level error, no MySQL error code); a refusal the server sent fails at once."""
    import pymysql

    deadline = time.monotonic() + 180
    while True:
        try:
            return _my(host, port, password, tls=tls, user=user)
        except pymysql.err.OperationalError as exc:
            if (exc.args and exc.args[0] != 2003) or time.monotonic() >= deadline:
                raise
        time.sleep(2)


def _rows(conn, sql, params=None):
    with conn.cursor() as cur:
        cur.execute(sql, params)
        return [tuple(r) for r in cur.fetchall()] if cur.description else []


def _my_refusal(connect):
    """``(error number, message)`` of a login the server refused. An unexpected admission
    raises, naming the session it opened."""
    import pymysql

    try:
        conn = connect()
    except pymysql.err.MySQLError as exc:
        return tuple(exc.args[:2])
    try:
        own = _rows(conn, "SELECT CURRENT_USER(), DATABASE()")
    finally:
        conn.close()
    raise AssertionError(f"expected the login to be refused, but it was admitted: {own!r}")


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:native", "net:private", "plane:control", "plane:data")
def run(ctx) -> None:
    """After RDS-managed admin credentials are turned on, the managed secret's username and password log
    in as the admin user and the previous password is refused with 1045.
    Reference: https://docs.aws.amazon.com/AmazonRDS/latest/UserGuide/rds-secrets-manager.html"""
    import json

    rds = ctx.client("rds")
    sm = ctx.client("secretsmanager")
    version, _family = _default_version(rds, "mysql")
    previous = _password()
    subnet_group, sg_id = _placement(ctx, 3306)
    secret = {}
    ctx.on_cleanup(lambda: _secret_retired(sm, secret.get("arn")))
    inst = _create_instance(ctx, rds, engine="mysql", version=version, password=previous,
                            subnet_group=subnet_group, sg_id=sg_id)
    inst_id = inst["DBInstanceIdentifier"]
    host, port = ctx.endpoint_host(inst["Endpoint"]["Address"], int(inst["Endpoint"]["Port"]))

    conn = _my_first(host, port, previous, tls=True)
    conn.close()

    rds.modify_db_instance(DBInstanceIdentifier=inst_id, ManageMasterUserPassword=True,
                           ApplyImmediately=True)
    managed = _poll_until(
        lambda: _instance(rds, inst_id),
        lambda i: i is not None and i.get("DBInstanceStatus") == "available"
        and (i.get("MasterUserSecret") or {}).get("SecretStatus") == "active"
        and not i.get("PendingModifiedValues"),
        timeout_s=1200, interval_s=15, description=f"{inst_id} managing its master password")
    secret["arn"] = managed["MasterUserSecret"]["SecretArn"]
    value = json.loads(sm.get_secret_value(SecretId=secret["arn"])["SecretString"])
    assert value.get("username") == managed["MasterUsername"], (
        f"the managed secret's username must be the MasterUsername; got {value.get('username')!r}")
    assert value.get("password") and value["password"] != previous, (
        "the managed secret must hold a new password, not the previous one")

    current = _poll_until(
        lambda: _my_refusal_or_session(lambda: _my(host, port, value["password"], tls=True)),
        lambda r: r == "admitted", timeout_s=300, interval_s=10,
        description="the managed secret's password admitted")
    assert current == "admitted"
    conn = _my(host, port, value["password"], tls=True)
    try:
        assert _rows(conn, "SELECT CURRENT_USER()") == [(f"{_MASTER}@%",)], (
            f"the secret's password must log in as {_MASTER}@%; got "
            f"{_rows(conn, 'SELECT CURRENT_USER()')!r}")
    finally:
        conn.close()

    number, message = _my_refusal(lambda: _my(host, port, previous, tls=True))
    prefix = f"Access denied for user '{_MASTER}'@'"
    client = message[len(prefix):].split("'", 1)[0] if message.startswith(prefix) else ""
    assert (number, message) == (1045, f"{prefix}{client}' (using password: YES)"), (
        f"the previous password must be refused with 1045 Access denied; got {(number, message)!r}")


def _my_refusal_or_session(connect):
    """'admitted' when the login opens a session, else the server's (number, message)."""
    import pymysql

    try:
        conn = connect()
    except pymysql.err.MySQLError as exc:
        return tuple(exc.args[:2])
    conn.close()
    return "admitted"


def _secret_retired(sm, arn):
    """RDS retires its managed secret with the instance: once the instance is gone the secret is
    absent or scheduled for deletion; one still live is a leak, and this raises naming it."""
    if arn is None:
        return

    def state():
        try:
            return "deleted" if sm.describe_secret(SecretId=arn).get("DeletedDate") else "live"
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return "deleted"
            raise

    _poll_until(state, lambda s: s == "deleted", timeout_s=300, interval_s=10,
                description="the managed master-user secret retired with its instance")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
