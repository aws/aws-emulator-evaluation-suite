"""oracle-admin-user-contract."""

from __future__ import annotations

import secrets
import string
import time

import oracledb
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "oracle-admin-user-contract"
GROUP = "connection-semantics"
SERVICES = ["rds"]

_ADMIN = "sim2real"
_DBNAME = "ORCL"
_TAGS = [
    {"Key": "sim2real", "Value": "oracle-admin-user-contract"},
    {"Key": "sim2real:managed", "Value": "true"},
    {"Key": "sim2real:prefix", "Value": "sim2real-behav"},
]
_RETRYABLE = ("DependencyViolation", "InvalidDBInstanceState", "InvalidDBSubnetGroupStateFault",
              "InvalidDBParameterGroupState")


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


def _retrying_delete(undo, *not_found, timeout_s=900.0):
    """undo() until it succeeds or answers a not-found code; every other error raises."""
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
    """A fresh random admin password per run: letters and digits only."""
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
    """The region's default engine version for ``engine``."""
    versions = rds.describe_db_engine_versions(Engine=engine, DefaultOnly=True)["DBEngineVersions"]
    assert versions, f"no default {engine!r} engine version is offered in {rds.meta.region_name}"
    return versions[0]["EngineVersion"]


def _small_class(rds, engine, version, license_model):
    """The smallest orderable class for ``engine``/``version`` under ``license_model``."""
    for want in ("db.t3.small", "db.t3.medium", "db.m5.large"):
        options = rds.describe_orderable_db_instance_options(
            Engine=engine, EngineVersion=version, DBInstanceClass=want,
            LicenseModel=license_model, MaxRecords=20,
        )["OrderableDBInstanceOptions"]
        if options:
            return want
    raise AssertionError(f"no small class is orderable for {engine} {version} {license_model!r}")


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
        lambda: ec2.delete_security_group(GroupId=sg_id), "InvalidGroup.NotFound"))
    ec2.authorize_security_group_ingress(GroupId=sg_id, IpPermissions=[ctx.private_ingress(port)])
    group = ctx.unique_name("sim2real-behav-subnets-")
    rds.create_db_subnet_group(DBSubnetGroupName=group, DBSubnetGroupDescription="sim2real rds",
                               SubnetIds=net.private_subnet_ids, Tags=_TAGS)
    ctx.on_cleanup(lambda: _retrying_delete(
        lambda: rds.delete_db_subnet_group(DBSubnetGroupName=group), "DBSubnetGroupNotFoundFault"))
    return group, sg_id


def _ora_error(fn):
    """``(code, message)`` from the ORA- error ``fn()`` raises; an unexpected success RAISES."""
    try:
        result = fn()
    except oracledb.DatabaseError as exc:
        error, = exc.args
        return error.code, error.message
    raise AssertionError(f"Oracle rejects this call, but it SUCCEEDED and returned {result!r}")


def _help_url(code):
    """python-oracledb's thin-mode help-portal suffix for a numbered ORA- error."""
    # side-channel: python-oracledb (thin mode) appends this help-portal URL to every ORA- error
    # message it raises; the check never dials it, only reproduces the exact text its client
    # library builds from the error code.
    return f"https://docs.oracle.com/error-help/db/ora-{code:05}/"


def _connect(host, port, user, password, service_name):
    return oracledb.connect(user=user, password=password, host=host, port=port,
                            service_name=service_name, tcp_connect_timeout=20)


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:native",
      "net:private", "plane:data")
def run(ctx) -> None:
    """A wrong admin-user password is refused ORA-01017; ALTER SYSTEM is refused ORA-01031 while
    rdsadmin.rdsadmin_util still works, and v$version names the described engine version.
    A committed insert is visible to a second session, an uncommitted one is not.
    """
    rds = ctx.client("rds")
    engine = "oracle-se2"
    license_model = "license-included"
    version = _default_version(rds, engine)
    db_class = _small_class(rds, engine, version, license_model)
    password = _password()
    subnet_group, sg_id = _placement(ctx, 1521)

    inst_id = ctx.unique_name("sim2real-behav-ora-")
    rds.create_db_instance(
        DBInstanceIdentifier=inst_id, Engine=engine, EngineVersion=version,
        DBInstanceClass=db_class, AllocatedStorage=20, StorageType="gp3",
        MasterUsername=_ADMIN, MasterUserPassword=password, DBName=_DBNAME,
        LicenseModel=license_model, DBSubnetGroupName=subnet_group,
        VpcSecurityGroupIds=[sg_id], BackupRetentionPeriod=0, MultiAZ=False,
        PubliclyAccessible=False, DeletionProtection=False, Tags=_TAGS,
    )
    ctx.on_cleanup(lambda: _delete_instance(rds, inst_id))
    inst = _poll_until(
        lambda: _instance(rds, inst_id),
        lambda i: i is not None and i.get("DBInstanceStatus") == "available",
        timeout_s=2400, interval_s=2, description=f"db instance {inst_id} available")
    host, port = ctx.endpoint_host(inst["Endpoint"]["Address"], int(inst["Endpoint"]["Port"]))

    code, message = _ora_error(lambda: _connect(host, port, _ADMIN, password + "x", _DBNAME))
    expected = f"ORA-01017: invalid username/password; logon denied\nHelp: {_help_url(1017)}"
    assert (code, message) == (1017, expected), (
        f"a wrong password must be refused as ORA-01017 with its exact message; got {(code, message)!r}")

    conn = _connect(host, port, _ADMIN, password, _DBNAME)
    try:
        with conn.cursor() as cur:
            cur.execute("SELECT banner FROM v$version WHERE banner LIKE 'Oracle Database%'")
            banner = cur.fetchone()[0]
        release = version.split(".ru-")[0]  # the fixed 19c/21c release number, e.g. "19.0.0.0"
        major = release.split(".")[0]
        expected_fragment = f"Oracle Database {major}c Standard Edition 2 Release {release}.0"
        assert expected_fragment in banner, (
            f"the banner must name engine version {version!r}; got {banner!r}")

        code, message = _ora_error(lambda: conn.cursor().execute(
            "ALTER SYSTEM SET open_cursors = 500 SCOPE = MEMORY"))
        expected = f"ORA-01031: insufficient privileges\nHelp: {_help_url(1031)}"
        assert (code, message) == (1031, expected), (
            f"ALTER SYSTEM must be refused as ORA-01031 with its exact message; got {(code, message)!r}")

        # A role lives inside the instance, which the registered teardown deletes.
        role = ctx.unique_name("sim2real_role_").upper()
        with conn.cursor() as cur:
            cur.execute(f"CREATE ROLE {role}")
            cur.callproc("rdsadmin.rdsadmin_util.grant_sys_object", keyword_parameters={
                "p_obj_name": "V_$SESSION", "p_grantee": role, "p_privilege": "SELECT"})
            cur.execute("SELECT privilege FROM role_tab_privs WHERE role = :1", [role])
            granted = sorted(r[0] for r in cur.fetchall())
        assert granted == ["SELECT"], (
            f"rdsadmin.rdsadmin_util.grant_sys_object must be callable by the admin user; "
            f"granted {granted!r}")

        # A table lives inside the instance, which the registered teardown deletes.
        table = ctx.unique_name("sim2real_rt_").upper()
        with conn.cursor() as cur:
            cur.execute(f"CREATE TABLE {table} (id NUMBER PRIMARY KEY, val VARCHAR2(40))")
        with conn.cursor() as cur:
            cur.execute(f"INSERT INTO {table} (id, val) VALUES (1, 'alpha')")

        second = _connect(host, port, _ADMIN, password, _DBNAME)
        try:
            with second.cursor() as cur:
                cur.execute(f"SELECT val FROM {table} WHERE id = 1")
                before_commit = cur.fetchall()
            assert before_commit == [], (
                f"an uncommitted insert must not be visible to a second session; saw {before_commit!r}")
            conn.commit()
            with second.cursor() as cur:
                cur.execute(f"SELECT val FROM {table} WHERE id = 1")
                after_commit = cur.fetchall()
            assert after_commit == [("alpha",)], (
                f"a committed insert must be visible to a second session; saw {after_commit!r}")
        finally:
            second.close()
    finally:
        conn.close()


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
