"""sqlserver-express-admin-login-identity-and-privilege-boundary."""

from __future__ import annotations

import string
import time

import secrets

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "sqlserver-express-admin-login-identity-and-privilege-boundary"
GROUP = "overly-permissive"
SERVICES = ["rds"]

_ADMIN = "sim2real"
_TAGS = [
    {"Key": "sim2real", "Value": "sqlserver-express-admin-login-identity-and-privilege-boundary"},
    {"Key": "sim2real:managed", "Value": "true"},
    {"Key": "sim2real:prefix", "Value": "sim2real-behav"},
]

#: RDS's ``EngineVersion`` major.minor to the SQL Server release it names (Microsoft's own mapping).
_RELEASE_YEAR = {
    "8.00": "2000", "9.00": "2005", "10.00": "2008", "10.50": "2008 R2",
    "11.00": "2012", "12.00": "2014", "13.00": "2016", "14.00": "2017",
    "15.00": "2019", "16.00": "2022",
}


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


_RETRYABLE = ("DependencyViolation", "InvalidDBInstanceState", "InvalidDBSubnetGroupStateFault",
              "InvalidDBParameterGroupState")


def _retrying_delete(undo, *not_found, timeout_s=900.0):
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
        time.sleep(2)


def _password():
    """A fresh random admin password per run: letters and digits only (engines refuse / @ \" ')."""
    alphabet = string.ascii_letters + string.digits
    return "S2r" + "".join(secrets.choice(alphabet) for _ in range(25))


def _instance(rds, inst_id):
    try:
        found = rds.describe_db_instances(DBInstanceIdentifier=inst_id)["DBInstances"]
        return found[0] if found else None
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "DBInstanceNotFound":
            return None
        raise


def _delete_instance(rds, inst_id):
    _retrying_delete(
        lambda: rds.delete_db_instance(DBInstanceIdentifier=inst_id, SkipFinalSnapshot=True,
                                       DeleteAutomatedBackups=True),
        "DBInstanceNotFound", timeout_s=1800.0)
    _poll_until(lambda: _instance(rds, inst_id), lambda i: i is None, timeout_s=1800,
                interval_s=2, description=f"db instance {inst_id} gone")


def _default_version(rds, engine):
    """The region's default engine version and its parameter-group family."""
    versions = rds.describe_db_engine_versions(Engine=engine, DefaultOnly=True)["DBEngineVersions"]
    assert versions, f"no default {engine!r} engine version is offered in {rds.meta.region_name}"
    return versions[0]["EngineVersion"], versions[0]["DBParameterGroupFamily"]


def _small_class(rds, engine, version):
    """The smallest license-included class orderable for this engine version."""
    for want in ("db.t3.micro", "db.t3.small"):
        options = rds.describe_orderable_db_instance_options(
            Engine=engine, EngineVersion=version, DBInstanceClass=want,
            LicenseModel="license-included", MaxRecords=20,
        )["OrderableDBInstanceOptions"]
        if options:
            return want
    raise AssertionError(f"no small license-included class is orderable for {engine} {version}")


def _placement(ctx, port):
    """A security group admitting only the in-VPC runner to ``port`` and a DB subnet group over
    the shared network's private subnets; the check never modifies the shared network itself."""
    net = ctx.network()
    ec2 = ctx.client("ec2")
    rds = ctx.client("rds")
    sg_id = ec2.create_security_group(
        GroupName=ctx.unique_name("sim2real-behav-sg-"), Description="sim2real rds connection",
        VpcId=net.vpc_id, TagSpecifications=[{"ResourceType": "security-group", "Tags": _TAGS}],
    )["GroupId"]
    ctx.on_cleanup(lambda: _retrying_delete(
        lambda: ec2.delete_security_group(GroupId=sg_id), "InvalidGroup.NotFound"))
    ec2.authorize_security_group_ingress(GroupId=sg_id, IpPermissions=[ctx.private_ingress(port)])
    group = ctx.unique_name("sim2real-behav-subnets-")
    rds.create_db_subnet_group(DBSubnetGroupName=group, DBSubnetGroupDescription="sim2real rds",
                               SubnetIds=net.private_subnet_ids, Tags=_TAGS)
    ctx.on_cleanup(lambda: _retrying_delete(
        lambda: rds.delete_db_subnet_group(DBSubnetGroupName=group), "DBSubnetGroupNotFoundFault"))
    return group, sg_id


def _create_instance(ctx, rds, *, engine, version, password, subnet_group, sg_id):
    """A single-AZ, no-backup, gp3 instance with no public address; teardown registered before
    any assertion; returns the described instance once it reports ``available``."""
    inst_id = ctx.unique_name("sim2real-behav-mssql-")
    rds.create_db_instance(
        DBInstanceIdentifier=inst_id, Engine=engine, EngineVersion=version,
        DBInstanceClass=_small_class(rds, engine, version), AllocatedStorage=20,
        StorageType="gp3", LicenseModel="license-included",
        MasterUsername=_ADMIN, MasterUserPassword=password,
        DBSubnetGroupName=subnet_group, VpcSecurityGroupIds=[sg_id],
        BackupRetentionPeriod=0, MultiAZ=False, PubliclyAccessible=False,
        DeletionProtection=False, Tags=_TAGS,
    )
    ctx.on_cleanup(lambda: _delete_instance(rds, inst_id))
    inst = _poll_until(lambda: _instance(rds, inst_id),
                       lambda i: i is not None and i.get("DBInstanceStatus") == "available",
                       timeout_s=2100, interval_s=2, description=f"db instance {inst_id} available")
    return inst


def _server_error(exc):
    """``(server error number, message)`` of a pymssql error: the driver appends its own DB-Lib
    lines after the server's message, so the message is the text before the first of them."""
    # A login failure carries ((number, message),); a statement error carries (number, message).
    number, raw = exc.args[0] if isinstance(exc.args[0], tuple) else exc.args[:2]
    text = raw.decode("utf-8", "replace") if isinstance(raw, bytes) else str(raw)
    return number, text.split("DB-Lib error message", 1)[0].rstrip()


def _connect(host, port, user, password, *, timeout=30):
    import pymssql

    return pymssql.connect(
        server=host, port=port, user=user, password=password, database="master",
        encryption="require", login_timeout=timeout, timeout=timeout, autocommit=True,
    )


def _connect_first(host, port, user, password, *, budget_s=300):
    """The first login after 'available', retried only while the listener is not yet answering;
    a refusal the server itself sent (a login failure) fails at once."""
    import pymssql

    deadline = time.monotonic() + budget_s
    while True:
        try:
            return _connect(host, port, user, password)
        except pymssql.Error as exc:
            if _server_error(exc)[0] == 18456 or time.monotonic() >= deadline:
                raise
        time.sleep(2)


def _rows(conn, sql, params=None):
    with conn.cursor() as cur:
        cur.execute(sql, params)
        return [tuple(r) for r in cur.fetchall()] if cur.description is not None else []


def _tds_error(conn, sql):
    """``(server error number, message)`` of the error ``sql`` raises; AssertionError on success."""
    import pymssql

    try:
        _rows(conn, sql)
    except pymssql.Error as exc:
        return _server_error(exc)
    raise AssertionError(f"expected the engine to refuse {sql!r}, but it succeeded")


def _tds_refusal(connect):
    """``(server error number, message)`` of a login attempt refused by the server. An unexpected
    admission raises, naming the session it opened."""
    import pymssql

    try:
        conn = connect()
    except pymssql.Error as exc:
        return _server_error(exc)
    try:
        own = _rows(conn, "SELECT SYSTEM_USER")
    finally:
        conn.close()
    raise AssertionError(f"expected the login to be refused, but it was admitted: {own!r}")


@tags("axis:rejection", "cap:c3", "cap:c7", "concern:data-plane", "concern:negative-classes",
      "dp:native", "net:private", "plane:control", "plane:data")
def run(ctx) -> None:
    """The admin login on RDS for SQL Server Express is not sysadmin: CREATE LOGIN still works,
    ALTER SERVER CONFIGURATION is refused, and a wrong password is refused with error 18456.

    Reference: https://docs.aws.amazon.com/AmazonRDS/latest/UserGuide/SQLServer.Concepts.General.FeatureSupport.UnsupportedRoles.html
    """
    rds = ctx.client("rds")
    version, _family = _default_version(rds, "sqlserver-ex")
    password = _password()
    wrong = _password()
    assert wrong != password
    subnet_group, sg_id = _placement(ctx, 1433)
    inst = _create_instance(ctx, rds, engine="sqlserver-ex", version=version, password=password,
                            subnet_group=subnet_group, sg_id=sg_id)
    host, port = ctx.endpoint_host(inst["Endpoint"]["Address"], int(inst["Endpoint"]["Port"]))

    conn = _connect_first(host, port, _ADMIN, password)
    try:
        major_minor = ".".join(version.split(".")[:2])
        year = _RELEASE_YEAR.get(major_minor)
        assert year is not None, f"no known SQL Server release name for EngineVersion {version!r}"
        [(server_version, edition, sysadmin, encrypted)] = _rows(
            conn,
            "SELECT @@VERSION, CAST(SERVERPROPERTY('Edition') AS NVARCHAR(128)), "
            "IS_SRVROLEMEMBER('sysadmin'), "
            "(SELECT encrypt_option FROM sys.dm_exec_connections WHERE session_id = @@SPID)",
        )
        assert encrypted == "TRUE", f"the connection must be encrypted; encrypt_option={encrypted!r}"
        assert year in server_version, (
            f"@@VERSION must name SQL Server {year!r} for engine version {version!r}; "
            f"got {server_version!r}")
        assert edition == "Express Edition (64-bit)", (
            f"SERVERPROPERTY('Edition') must report Express; got {edition!r}")
        assert sysadmin == 0, (
            f"the admin login must not be a member of sysadmin; IS_SRVROLEMEMBER returned "
            f"{sysadmin!r}")

        new_login = ctx.unique_name("sim2real_login_").replace("-", "_")[:60]
        login_password = _password()
        _rows(conn, f"CREATE LOGIN [{new_login}] WITH PASSWORD = '{login_password}'")
        created = _rows(conn, "SELECT COUNT(*) FROM sys.server_principals WHERE name = %s",
                        (new_login,))
        assert created == [(1,)], f"CREATE LOGIN must be visible in sys.server_principals: {created!r}"

        number, message = _tds_error(conn, "ALTER SERVER CONFIGURATION SET PROCESS AFFINITY "
                                           "CPU=AUTO")
        expected_msg = "ALTER SERVER CONFIGURATION permission denied in database 'master'."
        assert (number, message) == (262, expected_msg), (
            f"ALTER SERVER CONFIGURATION must be refused with (262, {expected_msg!r}); "
            f"got {(number, message)!r}")
    finally:
        conn.close()

    number, message = _tds_refusal(lambda: _connect(host, port, _ADMIN, wrong))
    assert (number, message) == (
        18456, f"Login failed for user '{_ADMIN}'.",
    ), f"a wrong password must be refused with 18456 'Login failed'; got {(number, message)!r}"

    again = _connect(host, port, _ADMIN, password)
    try:
        assert _rows(again, "SELECT 6 * 7") == [(42,)], (
            "the right password must still log in after a refused attempt")
    finally:
        again.close()


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
