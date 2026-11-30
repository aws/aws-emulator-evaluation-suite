"""deploy-db-instance-cfn-connectivity."""
from __future__ import annotations

import functools
import json
import time
from typing import Any

from behavioral_harness import tags

CHECK = "deploy-db-instance-cfn-connectivity"
GROUP = "deploy"
SERVICES = ["rds"]


@tags("axis:happy-path", "cap:c3", "cap:c4", "concern:data-plane", "concern:deploy", "dp:native", "net:private",
      "plane:data")
def run(ctx) -> None:
    """A CloudFormation-deployed AWS::RDS::DBInstance reaches 'available' and its real
    Endpoint.Address/Port actually serve SQL traffic, not just stack CREATE_COMPLETE."""
    vpc_id, az_subnets = _pick_azs_with_subnets(ctx, count=2)
    subnet_ids = [s["SubnetId"] for s in az_subnets]
    user = "s2radmin"
    password = _admin_password()

    template = {
        "AWSTemplateFormatVersion": "2010-09-09",
        "Parameters": {
            "VpcId": {"Type": "AWS::EC2::VPC::Id"},
            "SubnetIds": {"Type": "List<AWS::EC2::Subnet::Id>"},
            "MasterUsername": {"Type": "String", "NoEcho": True},
            "AdminPassword": {"Type": "String", "NoEcho": True},
        },
        "Resources": {
            "DBSubnetGroup": {
                "Type": "AWS::RDS::DBSubnetGroup",
                "Properties": {
                    "DBSubnetGroupDescription": "sim2real behavioral connectivity test",
                    "SubnetIds": {"Ref": "SubnetIds"},
                },
            },
            "DBSecurityGroup": {
                "Type": "AWS::EC2::SecurityGroup",
                "Properties": {
                    "GroupDescription": "sim2real rds connectivity test",
                    "VpcId": {"Ref": "VpcId"},
                    "SecurityGroupIngress": [{
                        "IpProtocol": "tcp", "FromPort": 5432, "ToPort": 5432,
                        "SourceSecurityGroupId": ctx.runner_security_group(),
                    }],
                },
            },
            "DBInstance": {
                "Type": "AWS::RDS::DBInstance",
                "DeletionPolicy": "Delete",
                "Properties": {
                    "Engine": "postgres",
                    "DBInstanceClass": "db.t3.micro",
                    "AllocatedStorage": "20",
                    "MasterUsername": {"Ref": "MasterUsername"},
                    "MasterUserPassword": {"Ref": "AdminPassword"},
                    "DBSubnetGroupName": {"Ref": "DBSubnetGroup"},
                    "VPCSecurityGroups": [{"Ref": "DBSecurityGroup"}],
                    "PubliclyAccessible": False,
                    "BackupRetentionPeriod": 1,
                },
            },
        },
        "Outputs": {
            "EndpointAddress": {"Value": {"Fn::GetAtt": ["DBInstance", "Endpoint.Address"]}},
            "EndpointPort": {"Value": {"Fn::GetAtt": ["DBInstance", "Endpoint.Port"]}},
            "DBInstanceIdentifier": {"Value": {"Ref": "DBInstance"}},
        },
    }

    outputs = _deploy_cfn(
        ctx,
        json.dumps(template),
        parameters=[
            {"ParameterKey": "VpcId", "ParameterValue": vpc_id},
            {"ParameterKey": "SubnetIds", "ParameterValue": ",".join(subnet_ids)},
            {"ParameterKey": "MasterUsername", "ParameterValue": user},
            {"ParameterKey": "AdminPassword", "ParameterValue": password},
        ],
        timeout_s=2400,
    )

    rds = ctx.client("rds")
    instance_id = outputs["DBInstanceIdentifier"]
    desc = rds.describe_db_instances(DBInstanceIdentifier=instance_id)["DBInstances"][0]
    assert desc["DBInstanceStatus"] == "available", (
        f"expected 'available' after stack CREATE_COMPLETE, got {desc['DBInstanceStatus']!r}"
    )

    host = outputs["EndpointAddress"]
    port = int(outputs["EndpointPort"])
    host, port = ctx.endpoint_host(host, port)
    # The real fidelity signal: connect over the native Postgres wire protocol to the exact
    # Endpoint.Address/Port CloudFormation reported, and prove it actually serves SQL.
    _sql_roundtrip_with_retry(
        "postgres", host, port, user, password, "postgres", budget_s=300, base_env=ctx.subprocess_env(),
    )


# ===== helpers =====

def _admin_password() -> str:
    import secrets
    import string

    alphabet = string.ascii_letters + string.digits
    return "Sim2Real1" + "".join(secrets.choice(alphabet) for _ in range(12))


def _pick_azs_with_subnets(ctx, count: int = 2) -> tuple[str, list[dict]]:
    """Return (vpc_id, [private subnet, ...]) covering `count` distinct AZs, for a DBSubnetGroup."""
    ec2 = ctx.client("ec2")
    vpcs = ec2.describe_vpcs(Filters=[{"Name": "vpc-id", "Values": [ctx.network().vpc_id]}])["Vpcs"]
    if not vpcs:
        raise AssertionError(f"the run's shared network {ctx.network().vpc_id} is not visible")
    vpc_id = vpcs[0]["VpcId"]
    subnets = ec2.describe_subnets(Filters=[
        {"Name": "vpc-id", "Values": [vpc_id]},
        {"Name": "subnet-id", "Values": ctx.network().private_subnet_ids},
    ])["Subnets"]
    by_az: dict[str, dict] = {}
    for s in subnets:
        by_az.setdefault(s["AvailabilityZone"], s)
    if len(by_az) < count:
        raise AssertionError(
            f"VPC {vpc_id} has subnets in only {len(by_az)} AZ(s); need >= {count} for an RDS subnet group"
        )
    return vpc_id, list(by_az.values())[:count]


def _deploy_cfn(ctx, template_body: str, parameters: list[dict[str, str]] | None = None,
                 timeout_s: int = 2400) -> dict[str, str]:
    """Create a CloudFormation stack, poll to CREATE_COMPLETE, return its Outputs. Registers
    stack-delete cleanup (waits for DELETE_COMPLETE)."""
    cfn = ctx.client("cloudformation")
    stack_name = ctx.unique_name("sim2real-rds-cfn-")
    kwargs: dict[str, Any] = {
        "StackName": stack_name,
        "TemplateBody": template_body,
        "Tags": [{"Key": "sim2real", "Value": CHECK}],
    }
    if parameters:
        kwargs["Parameters"] = parameters

    def _cleanup() -> None:
        cfn.delete_stack(StackName=stack_name)
        waiter = cfn.get_waiter("stack_delete_complete")
        # Delay=30 * MaxAttempts=60 = 1800s, the suite's rds cleanup budget (CLEANUP_S["rds"]):
        # a longer wait is abandoned by the runner, leaving the wait unconfirmed though the
        # delete itself (already issued above) keeps running on AWS's side.
        waiter.wait(StackName=stack_name, WaiterConfig={"Delay": 2, "MaxAttempts": 900})

    cfn.create_stack(**kwargs)
    ctx.on_cleanup(_cleanup)

    deadline = time.monotonic() + timeout_s
    while True:
        desc = cfn.describe_stacks(StackName=stack_name)["Stacks"][0]
        status = desc["StackStatus"]
        if status == "CREATE_COMPLETE":
            return {o["OutputKey"]: o["OutputValue"] for o in desc.get("Outputs", [])}
        if status.endswith("FAILED") or "ROLLBACK" in status:
            events = cfn.describe_stack_events(StackName=stack_name)["StackEvents"]
            reasons = [
                e.get("ResourceStatusReason", "")
                for e in events
                if "FAILED" in e.get("ResourceStatus", "")
            ]
            raise AssertionError(f"stack {stack_name} entered {status}: {reasons}")
        if time.monotonic() >= deadline:
            raise AssertionError(
                f"stack {stack_name} did not reach CREATE_COMPLETE within {timeout_s}s "
                f"(status={status})"
            )
        time.sleep(2)


import shutil
import subprocess


def _cli_available(binary: str) -> bool:

    return shutil.which(binary) is not None


def _pg_roundtrip_driver(host, port, user, password, dbname) -> None:
    """SELECT 1 + create/insert/select via psycopg. Raises ImportError if the driver is absent."""
    import psycopg

    conn = psycopg.connect(
        host=host, port=int(port), user=user, password=password, dbname=dbname, connect_timeout=15,
        cursor_factory=psycopg.ClientCursor,
    )
    try:
        conn.autocommit = True
        cur = conn.cursor()
        cur.execute("SELECT 1")
        assert cur.fetchone()[0] == 1, "SELECT 1 did not return 1"
        cur.execute("CREATE TABLE IF NOT EXISTS sim2real_dp (id INT PRIMARY KEY, val TEXT)")
        # Idempotent write: a within-run retry (or a reused DB) must not hit a duplicate-key error,
        # which would fall through to the generic warm-up retry and burn the whole budget as a
        # spurious FAIL. Upsert keeps the round-trip repeatable.
        cur.execute(
            "INSERT INTO sim2real_dp (id, val) VALUES (1, 'sim2real') "
            "ON CONFLICT (id) DO UPDATE SET val = EXCLUDED.val"
        )
        cur.execute("SELECT val FROM sim2real_dp WHERE id = 1")
        assert cur.fetchone()[0] == "sim2real", "row did not round-trip"
        cur.close()
    finally:
        conn.close()


def _mysql_roundtrip_driver(host, port, user, password, dbname) -> None:
    """SELECT 1 + create/insert/select via pymysql. Raises ImportError if the driver is absent."""
    import pymysql

    conn = pymysql.connect(
        host=host, port=int(port), user=user, password=password, database=dbname, connect_timeout=15,
    )
    try:
        with conn.cursor() as cur:
            cur.execute("SELECT 1")
            assert cur.fetchone()[0] == 1, "SELECT 1 did not return 1"
            cur.execute("CREATE TABLE IF NOT EXISTS sim2real_dp (id INT PRIMARY KEY, val VARCHAR(64))")
            # Idempotent write (see _pg_roundtrip_driver): a retry / reused DB must not duplicate-key.
            cur.execute(
                "INSERT INTO sim2real_dp (id, val) VALUES (1, 'sim2real') "
                "ON DUPLICATE KEY UPDATE val = VALUES(val)"
            )
            cur.execute("SELECT val FROM sim2real_dp WHERE id = 1")
            assert cur.fetchone()[0] == "sim2real", "row did not round-trip"
        conn.commit()
    finally:
        conn.close()


def _pg_roundtrip_cli(host, port, user, password, dbname, *, base_env) -> None:
    """Same round-trip via the psql CLI (fallback when psycopg is absent)."""

    env = dict(base_env, PGPASSWORD=password, PGCONNECT_TIMEOUT="15")
    sql = (
        "SELECT 1;"
        "CREATE TABLE IF NOT EXISTS sim2real_dp (id INT PRIMARY KEY, val TEXT);"
        "INSERT INTO sim2real_dp (id, val) VALUES (1, 'sim2real') "
        "ON CONFLICT (id) DO UPDATE SET val = EXCLUDED.val;"
        "SELECT val FROM sim2real_dp WHERE id = 1;"
    )
    proc = subprocess.run(
        ["psql", "-h", str(host), "-p", str(port), "-U", user, "-d", dbname,
         "-v", "ON_ERROR_STOP=1", "-t", "-A", "-c", sql],
        env=env, capture_output=True, text=True, timeout=60,
    )
    # A non-zero exit means "could not connect / execute" — RETRYABLE warm-up, so it must NOT be an
    # AssertionError (the retry loop reads AssertionError as "connected but served wrong data" and
    # fails immediately, which would burn the whole budget on a still-warming endpoint).
    if proc.returncode != 0:
        raise ConnectionError(f"psql failed: {proc.stderr[-500:]}")
    assert "sim2real" in proc.stdout, f"expected round-tripped value in psql output: {proc.stdout!r}"


def _mysql_roundtrip_cli(host, port, user, password, dbname, *, base_env) -> None:
    """Same round-trip via the mysql CLI (fallback when pymysql is absent)."""

    sql = (
        "SELECT 1;"
        "CREATE TABLE IF NOT EXISTS sim2real_dp (id INT PRIMARY KEY, val VARCHAR(64));"
        "INSERT INTO sim2real_dp (id, val) VALUES (1, 'sim2real') "
        "ON DUPLICATE KEY UPDATE val = VALUES(val);"
        "SELECT val FROM sim2real_dp WHERE id = 1;"
    )
    # MYSQL_PWD, not -p<password>: a CLI password is visible to any local user via `ps` and makes
    # mysql print an "insecure" warning to stderr. (psql uses PGPASSWORD for the same reason.)
    env = dict(base_env, MYSQL_PWD=password)
    proc = subprocess.run(
        ["mysql", "-h", str(host), "-P", str(port), "-u", user,
         "--connect-timeout=15", "-N", "-B", dbname, "-e", sql],
        env=env, capture_output=True, text=True, timeout=60,
    )
    # Non-zero exit == retryable connection/warm-up failure, NOT a data mismatch (see _pg_*_cli).
    if proc.returncode != 0:
        raise ConnectionError(f"mysql failed: {proc.stderr[-500:]}")
    assert "sim2real" in proc.stdout, f"expected round-tripped value in mysql output: {proc.stdout!r}"


def _sql_roundtrip_with_retry(engine, host, port, user, password, dbname, *, budget_s=180, base_env) -> str:
    """Run the SQL round-trip for *engine* ("postgres"|"mysql"), preferring the Python driver and
    falling back to the CLI, retrying connection errors (endpoint / security-group warm-up) up to
    *budget_s*. Fails at once when neither client is installed or the round-trip served wrong
    data, and at the deadline when the data plane never answered. Returns a short label of the
    path taken."""
    import importlib

    if engine == "postgres":
        driver_fn, cli_fn, cli_bin, driver_name = (
            _pg_roundtrip_driver, functools.partial(_pg_roundtrip_cli, base_env=base_env), "psql", "psycopg",
        )
    else:  # mysql
        driver_fn, cli_fn, cli_bin, driver_name = (
            _mysql_roundtrip_driver, functools.partial(_mysql_roundtrip_cli, base_env=base_env), "mysql", "pymysql",
        )
    # Choose the connectivity path ONCE, up front: driver → CLI → honest skip.
    try:
        importlib.import_module(driver_name)
        path, driver_fn = f"driver:{driver_name}", driver_fn
    except ImportError:
        if not _cli_available(cli_bin):
            # Neither path exists on this runner: propagate the ImportError as-is, so it
            # grades a runner fault, not the target.
            raise
        path, driver_fn = f"cli:{cli_bin}", cli_fn

    deadline = time.monotonic() + budget_s
    last_exc = None
    while True:
        try:
            driver_fn(host, port, user, password, dbname)
            return path
        except AssertionError as exc:
            # Connected but SELECT 1 / row round-trip mismatched — a served-but-wrong data plane.
            # Immediate FAIL, not a connection-warmup retry.
            raise AssertionError(str(exc)) from exc
        except Exception as exc:  # noqa: BLE001 — connection warm-up, retry
            last_exc = exc
            if time.monotonic() >= deadline:
                raise AssertionError(
                    f"could not complete SQL round-trip to {engine} {host}:{port} within "
                    f"{budget_s}s: {last_exc!r}"
                ) from last_exc
            time.sleep(2)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
