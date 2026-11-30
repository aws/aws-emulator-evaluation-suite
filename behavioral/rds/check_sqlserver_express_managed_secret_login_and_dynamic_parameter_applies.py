"""sqlserver-express-managed-secret-login-and-dynamic-parameter-applies."""

from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "sqlserver-express-managed-secret-login-and-dynamic-parameter-applies"
GROUP = "instance-lifecycle"
SERVICES = ["rds"]

_ADMIN = "sim2real"
_PARAMETER = "max degree of parallelism"
_NEW_VALUE = "1"
_TAGS = [
    {"Key": "sim2real", "Value": "sqlserver-express-managed-secret-login-and-dynamic-parameter-applies"},
    {"Key": "sim2real:managed", "Value": "true"},
    {"Key": "sim2real:prefix", "Value": "sim2real-behav"},
]


def _budget_s(ctx, cap_s):
    """A poll's timeout: cap_s, bounded by the runner's remaining time less 5 s so the poll fails
    with its own message."""
    left = ctx.time_left()
    return cap_s if left is None else max(1.0, min(cap_s, left - 5.0))


def _budget_spent(ctx):
    """True when the runner's remaining time, not the wait's own deadline, ended a capped wait."""
    left = ctx.time_left()
    return left is not None and left <= 6.0


def _poll_until(ctx, probe, pred, *, cap_s, interval_s, description):
    """probe() until pred(value) under a deadline capped by the run budget; RAISE at the deadline
    naming the last value seen."""
    timeout_s = _budget_s(ctx, cap_s)
    deadline = time.monotonic() + timeout_s
    while True:
        last = probe()
        if pred(last):
            return last
        if time.monotonic() >= deadline:
            if _budget_spent(ctx):
                raise TimeoutError(f"{description}: the run budget ended first; not graded")
            raise AssertionError(f"{description} not observed within {timeout_s:.0f}s; last {last!r}")
        time.sleep(interval_s)


def _poll_teardown(probe, pred, *, timeout_s, interval_s, description):
    """A teardown wait: probe() until pred(value); RAISE at the deadline naming the last value."""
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
    _poll_teardown(lambda: _instance(rds, inst_id), lambda i: i is None, timeout_s=1800,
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


def _create_parameter_group(ctx, rds, family):
    """A fresh DB parameter group in ``family``, deleted on cleanup."""
    name = ctx.unique_name("sim2real-behav-pg-")
    rds.create_db_parameter_group(
        DBParameterGroupName=name, DBParameterGroupFamily=family,
        Description="sim2real sqlserver dynamic parameter check", Tags=_TAGS,
    )
    ctx.on_cleanup(lambda: _retrying_delete(
        lambda: rds.delete_db_parameter_group(DBParameterGroupName=name),
        "DBParameterGroupNotFound"))
    return name


def _create_instance(ctx, rds, *, engine, version, parameter_group, subnet_group, sg_id):
    """A single-AZ, no-backup, gp3 instance with no public address and an RDS-managed admin
    secret (no password passed in); teardown registered before any assertion; returns the
    described instance once it reports ``available``."""
    inst_id = ctx.unique_name("sim2real-behav-mssql-")
    rds.create_db_instance(
        DBInstanceIdentifier=inst_id, Engine=engine, EngineVersion=version,
        DBInstanceClass=_small_class(rds, engine, version), AllocatedStorage=20,
        StorageType="gp3", LicenseModel="license-included",
        MasterUsername=_ADMIN, ManageMasterUserPassword=True,
        DBParameterGroupName=parameter_group,
        DBSubnetGroupName=subnet_group, VpcSecurityGroupIds=[sg_id],
        BackupRetentionPeriod=0, MultiAZ=False, PubliclyAccessible=False,
        DeletionProtection=False, Tags=_TAGS,
    )
    ctx.on_cleanup(lambda: _delete_instance(rds, inst_id))
    inst = _poll_until(
        ctx,
        lambda: _instance(rds, inst_id),
        lambda i: i is not None and i.get("DBInstanceStatus") == "available"
        and (i.get("MasterUserSecret") or {}).get("SecretStatus") == "active",
        cap_s=2100, interval_s=2,
        description=f"db instance {inst_id} available with an active managed secret",
    )
    return inst


def _server_error(exc):
    """``(server error number, message)`` of a pymssql error: the driver appends its own DB-Lib
    lines after the server's message, so the message is the text before the first of them."""
    number, raw = exc.args[0] if isinstance(exc.args[0], tuple) else exc.args[:2]
    text = raw.decode("utf-8", "replace") if isinstance(raw, bytes) else str(raw)
    return number, text.split("DB-Lib error message", 1)[0].rstrip()


def _connect(host, port, user, password, *, timeout=30):
    import pymssql

    return pymssql.connect(
        server=host, port=port, user=user, password=password, database="master",
        encryption="require", login_timeout=timeout, timeout=timeout, autocommit=True,
    )


def _connect_first(ctx, host, port, user, password, *, cap_s=300):
    """The first login after 'available', retried only while the listener is not yet answering;
    a refusal the server itself sent (a login failure) fails at once."""
    import pymssql

    timeout_s = _budget_s(ctx, cap_s)
    deadline = time.monotonic() + timeout_s
    while True:
        try:
            return _connect(host, port, user, password)
        except pymssql.Error as exc:
            if _server_error(exc)[0] == 18456:
                raise
            if time.monotonic() >= deadline:
                if _budget_spent(ctx):
                    raise TimeoutError("the first login: the run budget ended first; not graded") from exc
                raise
        time.sleep(2)


def _rows(conn, sql, params=None):
    with conn.cursor() as cur:
        cur.execute(sql, params)
        return [tuple(r) for r in cur.fetchall()] if cur.description is not None else []


def _parameter(rds, pg_name, name):
    """The DescribeDBParameters entry for ``name`` in ``pg_name``."""
    pages = rds.get_paginator("describe_db_parameters").paginate(DBParameterGroupName=pg_name)
    found = [p for page in pages for p in page["Parameters"] if p["ParameterName"] == name]
    assert len(found) == 1, f"parameter group {pg_name!r} lists {name!r} as {found!r}"
    return found[0]


@tags("axis:happy-path", "cap:c3", "cap:c4", "concern:data-plane", "concern:representation",
      "dp:native", "net:private", "plane:control", "plane:data")
def run(ctx) -> None:
    """The RDS-managed admin secret logs in over the native protocol, and a dynamic parameter
    group change applies without a reboot and is visible through sys.configurations.
    """
    rds = ctx.client("rds")
    version, family = _default_version(rds, "sqlserver-ex")
    subnet_group, sg_id = _placement(ctx, 1433)
    parameter_group = _create_parameter_group(ctx, rds, family)
    inst = _create_instance(ctx, rds, engine="sqlserver-ex", version=version,
                            parameter_group=parameter_group, subnet_group=subnet_group, sg_id=sg_id)
    host, port = ctx.endpoint_host(inst["Endpoint"]["Address"], int(inst["Endpoint"]["Port"]))

    described = _parameter(rds, parameter_group, _PARAMETER)
    assert (described.get("ApplyType"), described.get("IsModifiable")) == ("dynamic", True), (
        f"{_PARAMETER!r} must be a modifiable dynamic parameter in {family!r}; DescribeDBParameters "
        f"lists {described!r}")

    secret_arn = inst["MasterUserSecret"]["SecretArn"]
    secret = json.loads(ctx.client("secretsmanager").get_secret_value(SecretId=secret_arn)["SecretString"])
    assert secret["username"] == _ADMIN, (
        f"the managed admin secret must hold the admin user {_ADMIN!r}; it holds "
        f"{secret['username']!r}")

    conn = _connect_first(ctx, host, port, _ADMIN, secret["password"])
    try:
        identity = _rows(conn, "SELECT SYSTEM_USER")
        assert identity == [(_ADMIN,)], (
            f"a login using the RDS-managed secret must authenticate as {_ADMIN!r}: {identity!r}")

        baseline = _rows(conn, "SELECT CAST(value_in_use AS INT) FROM sys.configurations WHERE name = %s",
                         (_PARAMETER,))
        assert baseline == [(0,)], (
            f"{_PARAMETER!r} must start at its engine default of 0 on a fresh parameter group: "
            f"{baseline!r}")

        rds.modify_db_parameter_group(
            DBParameterGroupName=parameter_group,
            Parameters=[{"ParameterName": _PARAMETER, "ParameterValue": _NEW_VALUE,
                        "ApplyMethod": "immediate"}],
        )

        # The engine value is the proof: the group's ParameterApplyStatus can read pending-reboot
        # after an immediate dynamic change, and the session opened before it shows no reboot.
        _poll_until(
            ctx,
            lambda: _rows(conn, "SELECT CAST(value_in_use AS INT) FROM sys.configurations WHERE name = %s",
                         (_PARAMETER,)),
            lambda rows: rows == [(int(_NEW_VALUE),)],
            cap_s=420, interval_s=2,
            description=f"sys.configurations value_in_use for {_PARAMETER!r} reaching {_NEW_VALUE}",
        )
    finally:
        conn.close()


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
