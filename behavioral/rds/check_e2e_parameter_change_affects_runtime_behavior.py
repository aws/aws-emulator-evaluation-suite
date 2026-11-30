"""e2e-parameter-change-affects-runtime-behavior."""
from __future__ import annotations

import secrets
import time

from behavioral_harness import tags
from fidelity_tests_runner import RequiredToolMissing

CHECK = "e2e-parameter-change-affects-runtime-behavior"
GROUP = "e2e"
SERVICES = ["rds"]


@tags("axis:happy-path", "cap:c3", "cap:c4", "concern:data-plane", "concern:representation", "dp:native", "net:private",
      "plane:data")
def run(ctx) -> None:
    """Setting statement_timeout in a custom DB parameter group actually changes engine runtime
    behavior on the associated instance: a query that runs longer than the timeout is killed by
    the engine, while a fast query on the same connection still succeeds."""
    rds = ctx.client("rds")
    ec2 = ctx.client("ec2")
    kind = _sql_client_kind()
    if kind is None:
        raise RequiredToolMissing(['psycopg', 'psql'])

    default_engine = rds.describe_db_engine_versions(Engine="postgres", DefaultOnly=True)["DBEngineVersions"][0]
    family = default_engine["DBParameterGroupFamily"]

    net = _create_network(ctx, ec2, 5432)
    subnet_group = _create_subnet_group(ctx, rds, net["subnet_ids"])
    sg_id = net["sg_id"]

    pg_name = ctx.unique_name("sim2real-rds-pg-")
    rds.create_db_parameter_group(
        DBParameterGroupName=pg_name, DBParameterGroupFamily=family, Description="sim2real behavioral check"
    )
    ctx.on_cleanup(lambda: rds.delete_db_parameter_group(DBParameterGroupName=pg_name))
    rds.modify_db_parameter_group(
        DBParameterGroupName=pg_name,
        Parameters=[{"ParameterName": "statement_timeout", "ParameterValue": "500", "ApplyMethod": "immediate"}],
    )

    param = _describe_parameter(rds, pg_name, "statement_timeout")
    assert param is not None and param["ParameterValue"] == "500", (
        f"modified parameter group does not report statement_timeout=500: {param!r}"
    )

    password = "S2r" + secrets.token_urlsafe(18)
    inst_id = ctx.unique_name("sim2real-rds-paramtest-")
    rds.create_db_instance(
        DBInstanceIdentifier=inst_id,
        DBInstanceClass="db.t3.micro",
        Engine="postgres",
        MasterUsername="sim2real",
        MasterUserPassword=password,
        AllocatedStorage=20,
        DBName="sim2real",
        VpcSecurityGroupIds=[sg_id],
        DBSubnetGroupName=subnet_group,
        DBParameterGroupName=pg_name,
        PubliclyAccessible=False,
        Tags=[{"Key": "sim2real", "Value": "true"}],
    )
    ctx.on_cleanup(lambda: _delete_instance_and_wait(rds, DBInstanceIdentifier=inst_id, SkipFinalSnapshot=True))
    inst = _wait_instance_available(rds, inst_id, timeout_s=_budget_s(ctx, 1800), ctx=ctx)
    host, port = inst["Endpoint"]["Address"], inst["Endpoint"]["Port"]
    host_dial, port_dial = ctx.endpoint_host(host, int(port))

    _poll_until(
        lambda: rds.describe_db_instances(DBInstanceIdentifier=inst_id)["DBInstances"][0]["DBParameterGroups"][0][
            "ParameterApplyStatus"
        ],
        lambda status: status == "in-sync",
        timeout_s=_budget_s(ctx, 300), interval_s=1, ctx=ctx,
    )

    fast_rows = _pg_exec_retry(host_dial, port_dial, "sim2real", password, "sim2real", kind, "SELECT 1", budget_s=_budget_s(ctx, 600), base_env=ctx.subprocess_env(), ctx=ctx)
    assert fast_rows and str(fast_rows[0][0]) == "1", (
        f"fast query under the timeout should still succeed, got {fast_rows!r}"
    )

    error_text = _pg_exec_expect_error(host_dial, port_dial, "sim2real", password, "sim2real", kind, "SELECT pg_sleep(2)", budget_s=_budget_s(ctx, 600), base_env=ctx.subprocess_env(), ctx=ctx)
    assert "statement timeout" in error_text.lower(), (
        f"slow query was not canceled by statement_timeout=500ms: {error_text!r}"
    )


def _create_network(ctx, ec2, port: int) -> dict:
    """The run's shared network: its private subnets (one per AZ, up to 3) and a security group
    admitting only the in-VPC runner on ``port``; the check never modifies the network."""
    net = ctx.network()
    subnet_ids = net.private_subnet_ids[:3]
    if len(subnet_ids) < 2:
        raise AssertionError("shared network lacks private subnets in >= 2 AZs; cannot create a DB subnet group")

    sg_id = ec2.create_security_group(
        GroupName=ctx.unique_name("sim2real-rds-sg-"),
        Description="sim2real rds behavioral check",
        VpcId=net.vpc_id,
    )["GroupId"]
    ctx.on_cleanup(lambda: _retry_delete(lambda: ec2.delete_security_group(GroupId=sg_id)))
    ec2.authorize_security_group_ingress(GroupId=sg_id, IpPermissions=[ctx.private_ingress(port)])
    return {"vpc_id": net.vpc_id, "subnet_ids": subnet_ids, "sg_id": sg_id}


def _retry_delete(fn, attempts: int = 15, delay: float = 2.0) -> None:
    last: Exception | None = None
    for _ in range(attempts):
        try:
            fn()
            return
        except Exception as exc:  # noqa: BLE001 - retry only known dependency-not-yet-released codes
            code = getattr(exc, "response", {}).get("Error", {}).get("Code", "")
            if code in ("DependencyViolation", "InvalidGroup.InUse", "InvalidVpcID.InUse", "InvalidSubnetID.InUse"):
                last = exc
                time.sleep(delay)
                continue
            raise
    if last is not None:
        raise last


def _create_subnet_group(ctx, rds, subnet_ids: list[str]) -> str:
    name = ctx.unique_name("sim2real-rds-subnetgrp-")
    rds.create_db_subnet_group(
        DBSubnetGroupName=name, DBSubnetGroupDescription="sim2real behavioral check", SubnetIds=subnet_ids
    )
    ctx.on_cleanup(lambda: rds.delete_db_subnet_group(DBSubnetGroupName=name))
    return name


def _describe_parameter(rds, pg_name: str, param_name: str) -> dict | None:
    paginator = rds.get_paginator("describe_db_parameters")
    for page in paginator.paginate(DBParameterGroupName=pg_name):
        for p in page["Parameters"]:
            if p["ParameterName"] == param_name:
                return p
    return None


def _budget_s(ctx, cap_s):
    """A poll's timeout: cap_s, bounded by the runner's remaining time less 5 s so the poll fails
    with its own message."""
    left = ctx.time_left()
    return cap_s if left is None else max(1.0, min(cap_s, left - 5.0))


def _budget_spent(ctx):
    """True when the runner's remaining time, not the wait's own deadline, ended a capped wait."""
    left = ctx.time_left()
    return left is not None and left <= 6.0


def _wait_instance_available(rds, instance_id: str, timeout_s: float, ctx=None) -> dict:
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        inst = rds.describe_db_instances(DBInstanceIdentifier=instance_id)["DBInstances"][0]
        last = inst["DBInstanceStatus"]
        if last == "available":
            return inst
        if last == "failed":
            raise AssertionError(f"instance {instance_id} entered terminal bad status {last}")
        time.sleep(2)
    if ctx is not None and _budget_spent(ctx):
        raise TimeoutError(f"instance {instance_id} available: the run budget ended first; not graded")
    raise AssertionError(f"instance {instance_id} did not become available within {timeout_s:.0f}s, last={last}")


def _poll_until(probe, predicate, *, timeout_s: float, interval_s: float, ctx=None):
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if predicate(last):
            return last
        time.sleep(interval_s)
    if ctx is not None and _budget_spent(ctx):
        raise TimeoutError("polled condition: the run budget ended first; not graded")
    raise AssertionError(f"condition never became true within {timeout_s:.0f}s, last={last!r}")


def _sql_client_kind() -> str | None:
    try:
        import psycopg  # noqa: F401

        return "driver"
    except ImportError:
        import shutil

        if shutil.which("psql"):
            return "cli"
    return None


def _pg_exec(host, port, user, password, dbname, kind, sql, *, base_env):
    if kind == "driver":
        import psycopg

        conn = psycopg.connect(host=host, port=int(port), user=user, password=password, dbname=dbname, connect_timeout=10, cursor_factory=psycopg.ClientCursor)
        try:
            conn.autocommit = True
            cur = conn.cursor()
            cur.execute(sql)
            try:
                rows = cur.fetchall()
            except Exception:
                rows = None
            cur.close()
            return rows
        finally:
            conn.close()
    else:
        import subprocess

        env = dict(base_env, PGPASSWORD=password, PGCONNECT_TIMEOUT="10")
        proc = subprocess.run(
            ["psql", "-h", str(host), "-p", str(port), "-U", user, "-d", dbname,
             "-v", "ON_ERROR_STOP=1", "-t", "-A", "-c", sql],
            env=env, capture_output=True, text=True, timeout=30,
        )
        if proc.returncode != 0:
            raise ConnectionError(f"psql failed: {proc.stderr[-500:]}")
        return [tuple(line.split("|")) for line in proc.stdout.strip().splitlines() if line]


def _pg_exec_retry(host, port, user, password, dbname, kind, sql, budget_s: float = 600, *, base_env, ctx=None):
    deadline = time.monotonic() + budget_s
    last: Exception | None = None
    while True:
        try:
            return _pg_exec(host, port, user, password, dbname, kind, sql, base_env=base_env)
        except Exception as exc:  # noqa: BLE001 - retry connection warm-up
            last = exc
            if time.monotonic() >= deadline:
                if ctx is not None and _budget_spent(ctx):
                    raise TimeoutError(f"SQL against {host}:{port}: the run budget ended first; not graded") from last
                raise ConnectionError(f"could not run SQL against {host}:{port} within {budget_s:.0f}s: {last!r}") from last
            time.sleep(2)


def _pg_exec_expect_error(host, port, user, password, dbname, kind, sql, budget_s: float = 600, *, base_env, ctx=None) -> str:
    """Like _pg_exec_retry, but the SQL is EXPECTED to raise a server-side error (not a connection
    failure). Connection warm-up errors are retried; once connected, any exception from executing
    *sql* is captured and its text returned instead of propagating, since that is the expected
    outcome under test."""
    deadline = time.monotonic() + budget_s
    last: Exception | None = None
    while True:
        try:
            if kind == "driver":
                import psycopg

                conn = psycopg.connect(host=host, port=int(port), user=user, password=password, dbname=dbname, connect_timeout=10, cursor_factory=psycopg.ClientCursor)
                try:
                    conn.autocommit = True
                    cur = conn.cursor()
                    try:
                        cur.execute(sql)
                        return ""  # no error raised -- caller's substring check will fail loudly
                    except Exception as exc:  # noqa: BLE001 - this IS the expected server error
                        return str(exc)
                    finally:
                        cur.close()
                finally:
                    conn.close()
            else:
                import subprocess

                env = dict(base_env, PGPASSWORD=password, PGCONNECT_TIMEOUT="10")
                proc = subprocess.run(
                    ["psql", "-h", str(host), "-p", str(port), "-U", user, "-d", dbname, "-c", sql],
                    env=env, capture_output=True, text=True, timeout=30,
                )
                if proc.returncode == 0:
                    return ""
                return proc.stderr
        except Exception as exc:  # noqa: BLE001 - connection warm-up, retry
            last = exc
            if time.monotonic() >= deadline:
                if ctx is not None and _budget_spent(ctx):
                    raise TimeoutError(f"connection to {host}:{port}: the run budget ended first; not graded") from last
                raise ConnectionError(f"could not connect to {host}:{port} within {budget_s:.0f}s: {last!r}") from last
            time.sleep(2)


def _delete_instance_and_wait(rds, **kwargs) -> None:
    """Delete a DB instance and wait until it is gone, so the teardowns after it succeed."""
    rds.delete_db_instance(**kwargs)
    rds.get_waiter("db_instance_deleted").wait(
        DBInstanceIdentifier=kwargs["DBInstanceIdentifier"], WaiterConfig={"Delay": 2, "MaxAttempts": 600}
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
