"""e2e-read-replica-promotion-independent-writes."""
from __future__ import annotations

import secrets
import time
from typing import Any

from behavioral_harness import tags
from fidelity_tests_runner import RequiredToolMissing

CHECK = "e2e-read-replica-promotion-independent-writes"
GROUP = "e2e"
SERVICES = ["rds"]


@tags("axis:happy-path", "cap:c2", "cap:c4", "concern:data-plane", "dp:native", "net:private", "plane:data")
def run(ctx) -> None:
    """Writes to a primary replicate to its read replica; after PromoteReadReplica, writes to the
    former replica no longer appear on the primary (the two are independent writable instances)."""
    rds = ctx.client("rds")
    ec2 = ctx.client("ec2")
    kind = _sql_client_kind()
    if kind is None:
        raise RequiredToolMissing(['psycopg', 'psql'])

    vpc_id = _default_vpc_id(ec2, ctx=ctx)
    subnet_group = _create_subnet_group(ctx, rds)
    sg_id = _create_db_sg(ctx, ec2, vpc_id, 5432)

    password = "S2r" + secrets.token_urlsafe(18)
    primary_id = ctx.unique_name("sim2real-rds-primary-")
    rds.create_db_instance(
        DBInstanceIdentifier=primary_id,
        DBInstanceClass="db.t3.micro",
        Engine="postgres",
        MasterUsername="sim2real",
        MasterUserPassword=password,
        AllocatedStorage=20,
        DBName="sim2real",
        VpcSecurityGroupIds=[sg_id],
        DBSubnetGroupName=subnet_group,
        PubliclyAccessible=False,
        BackupRetentionPeriod=1,
        Tags=[{"Key": "sim2real", "Value": "true"}],
    )
    ctx.on_cleanup(lambda: _delete_instance_and_wait(rds, DBInstanceIdentifier=primary_id, SkipFinalSnapshot=True))
    primary = _wait_instance_status(rds, primary_id, {"available"}, timeout_s=1800)
    p_host, p_port = primary["Endpoint"]["Address"], primary["Endpoint"]["Port"]
    p_host_dial, p_port_dial = ctx.endpoint_host(p_host, int(p_port))

    replica_id = ctx.unique_name("sim2real-rds-replica-")
    rds.create_db_instance_read_replica(
        DBInstanceIdentifier=replica_id,
        SourceDBInstanceIdentifier=primary_id,
        DBInstanceClass="db.t3.micro",
        PubliclyAccessible=False,
        VpcSecurityGroupIds=[sg_id],
        Tags=[{"Key": "sim2real", "Value": "true"}],
    )
    ctx.on_cleanup(lambda: _delete_instance_and_wait(rds, DBInstanceIdentifier=replica_id, SkipFinalSnapshot=True))
    replica = _wait_instance_status(rds, replica_id, {"available"}, timeout_s=1800)
    r_host, r_port = replica["Endpoint"]["Address"], replica["Endpoint"]["Port"]
    r_host_dial, r_port_dial = ctx.endpoint_host(r_host, int(r_port))

    _pg_exec_retry(p_host_dial, p_port_dial, "sim2real", password, "sim2real", kind,
                    "CREATE TABLE sim2real_repl (id INT PRIMARY KEY, val TEXT)", base_env=ctx.subprocess_env())
    seed = ctx.unique_name("seed-")
    _pg_exec_retry(p_host_dial, p_port_dial, "sim2real", password, "sim2real", kind,
                    f"INSERT INTO sim2real_repl (id, val) VALUES (1, '{seed}')", base_env=ctx.subprocess_env())

    _poll_until(
        lambda: _pg_exec_retry(r_host_dial, r_port_dial, "sim2real", password, "sim2real", kind,
                                "SELECT val FROM sim2real_repl WHERE id = 1", base_env=ctx.subprocess_env()),
        lambda rows: bool(rows) and rows[0][0] == seed,
        timeout_s=300, interval_s=10,
    )

    rds.promote_read_replica(DBInstanceIdentifier=replica_id)
    _wait_instance_status(rds, replica_id, {"available"}, timeout_s=1800, require_no_source=True, rds_client=rds)

    primary_marker = ctx.unique_name("primary-after-")
    replica_marker = ctx.unique_name("replica-after-")
    _pg_exec_retry(p_host_dial, p_port_dial, "sim2real", password, "sim2real", kind,
                    f"INSERT INTO sim2real_repl (id, val) VALUES (2, '{primary_marker}')", base_env=ctx.subprocess_env())
    _pg_exec_retry(r_host_dial, r_port_dial, "sim2real", password, "sim2real", kind,
                    f"INSERT INTO sim2real_repl (id, val) VALUES (2, '{replica_marker}')", base_env=ctx.subprocess_env())

    replica_rows = _pg_exec_retry(r_host_dial, r_port_dial, "sim2real", password, "sim2real", kind,
                                   "SELECT val FROM sim2real_repl WHERE id = 2", base_env=ctx.subprocess_env())
    replica_got = replica_rows[0][0] if replica_rows else None
    if replica_got != replica_marker:
        msg = f"promoted replica did not accept its own independent write: id=2 is {replica_got!r}, expected {replica_marker!r}"
        raise AssertionError(msg)

    primary_rows = _pg_exec_retry(p_host_dial, p_port_dial, "sim2real", password, "sim2real", kind,
                                   "SELECT val FROM sim2real_repl WHERE id = 2", base_env=ctx.subprocess_env())
    got = primary_rows[0][0] if primary_rows else None
    if got != primary_marker:
        msg = f"promoted replica's write leaked into primary: primary id=2 is {got!r}, expected {primary_marker!r}"
        raise AssertionError(msg)


def _default_vpc_id(ec2, *, ctx) -> str:
    vpcs = ec2.describe_vpcs(Filters=[{"Name": "vpc-id", "Values": [ctx.network().vpc_id]}])["Vpcs"]
    if not vpcs:
        raise AssertionError("no shared network VPC available to provision the RDS instances")
    return vpcs[0]["VpcId"]


def _create_subnet_group(ctx, rds) -> str:
    name = ctx.unique_name("sim2real-rds-subnetgrp-")
    rds.create_db_subnet_group(
        DBSubnetGroupName=name, DBSubnetGroupDescription="sim2real behavioral check",
        SubnetIds=ctx.network().private_subnet_ids,
    )
    ctx.on_cleanup(lambda: rds.delete_db_subnet_group(DBSubnetGroupName=name))
    return name


def _create_db_sg(ctx, ec2, vpc_id: str, port: int) -> str:
    name = ctx.unique_name("sim2real-rds-sg-")
    sg_id = ec2.create_security_group(
        GroupName=name, Description="sim2real rds behavioral check", VpcId=vpc_id
    )["GroupId"]
    ctx.on_cleanup(lambda: ec2.delete_security_group(GroupId=sg_id))
    ec2.authorize_security_group_ingress(
        GroupId=sg_id,
        IpPermissions=[ctx.private_ingress(port)],
    )
    return sg_id


def _wait_instance_status(rds, instance_id: str, target_statuses: set[str], timeout_s: float,
                           require_no_source: bool = False, rds_client: Any = None) -> dict:
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        inst = rds.describe_db_instances(DBInstanceIdentifier=instance_id)["DBInstances"][0]
        last = inst["DBInstanceStatus"]
        if last in target_statuses:
            if require_no_source and inst.get("ReadReplicaSourceDBInstanceIdentifier"):
                time.sleep(2)
                continue
            return inst
        if last == "failed":
            raise AssertionError(f"instance {instance_id} entered terminal bad status {last}")
        time.sleep(2)
    raise AssertionError(f"instance {instance_id} did not reach {target_statuses} within {timeout_s}s, last={last}")


def _poll_until(probe, predicate, *, timeout_s: float, interval_s: float):
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if predicate(last):
            return last
        time.sleep(interval_s)
    raise AssertionError(f"condition never became true within {timeout_s}s, last={last!r}")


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


def _pg_exec_retry(host, port, user, password, dbname, kind, sql, budget_s: float = 600, *, base_env):
    deadline = time.monotonic() + budget_s
    last: Exception | None = None
    while True:
        try:
            return _pg_exec(host, port, user, password, dbname, kind, sql, base_env=base_env)
        except Exception as exc:  # noqa: BLE001 - retry connection warm-up
            last = exc
            if time.monotonic() >= deadline:
                raise ConnectionError(f"could not run SQL against {host}:{port} within {budget_s}s: {last!r}") from last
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
