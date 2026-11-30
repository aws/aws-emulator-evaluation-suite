"""e2e-point-in-time-restore-recovers-data."""
from __future__ import annotations

import datetime as dt
import secrets
import time

from behavioral_harness import tags
from fidelity_tests_runner import RequiredToolMissing

CHECK = "e2e-point-in-time-restore-recovers-data"
GROUP = "e2e"
SERVICES = ["rds"]


@tags("axis:happy-path", "cap:c2", "cap:c4", "concern:data-plane", "dp:native", "net:private", "plane:data")
def run(ctx) -> None:
    """A row committed before a recorded timestamp is present in an instance restored via
    point-in-time restore to that timestamp; a row committed after it is absent."""
    rds = ctx.client("rds")
    ec2 = ctx.client("ec2")
    kind = _sql_client_kind()
    if kind is None:
        raise RequiredToolMissing(['psycopg', 'psql'])

    vpc_id = _default_vpc_id(ec2, ctx=ctx)
    subnet_group = _create_subnet_group(ctx, ec2, rds, vpc_id)
    sg_id = _create_open_sg(ctx, ec2, vpc_id, 5432)

    password = "S2r" + secrets.token_urlsafe(18)
    src_id = ctx.unique_name("sim2real-rds-pitr-src-")
    rds.create_db_instance(
        DBInstanceIdentifier=src_id,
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
    ctx.on_cleanup(lambda: _delete_instance_and_wait(rds,
        DBInstanceIdentifier=src_id, SkipFinalSnapshot=True, DeleteAutomatedBackups=True,
    ))
    src = _wait_instance_available(rds, src_id, timeout_s=1800)
    host, port = src["Endpoint"]["Address"], src["Endpoint"]["Port"]
    host_dial, port_dial = ctx.endpoint_host(host, int(port))

    before_marker = ctx.unique_name("before-")
    after_marker = ctx.unique_name("after-")

    _pg_exec_retry(host_dial, port_dial, "sim2real", password, "sim2real", kind,
                    "CREATE TABLE sim2real_pitr (id INT PRIMARY KEY, val TEXT)", base_env=ctx.subprocess_env())
    _pg_exec_retry(host_dial, port_dial, "sim2real", password, "sim2real", kind,
                    f"INSERT INTO sim2real_pitr (id, val) VALUES (1, '{before_marker}')", base_env=ctx.subprocess_env())
    restore_time = dt.datetime.now(dt.timezone.utc)

    # RDS continuous backups need time to catch up to "now" before that instant becomes a valid
    # RestoreTime (see "Restoring a DB instance to a specified time" -- LatestRestorableTime
    # trails real time by up to ~5 minutes for automated backups). Poll the documented signal
    # instead of sleeping a fixed duration.
    _poll_until(
        lambda: rds.describe_db_instances(DBInstanceIdentifier=src_id)["DBInstances"][0].get("LatestRestorableTime"),
        lambda lrt: lrt is not None and lrt > restore_time,
        timeout_s=1200, interval_s=20,
    )

    _pg_exec_retry(host_dial, port_dial, "sim2real", password, "sim2real", kind,
                    f"INSERT INTO sim2real_pitr (id, val) VALUES (2, '{after_marker}')", base_env=ctx.subprocess_env())

    dst_id = ctx.unique_name("sim2real-rds-pitr-dst-")
    rds.restore_db_instance_to_point_in_time(
        SourceDBInstanceIdentifier=src_id,
        TargetDBInstanceIdentifier=dst_id,
        RestoreTime=restore_time,
        DBInstanceClass="db.t3.micro",
        VpcSecurityGroupIds=[sg_id],
        DBSubnetGroupName=subnet_group,
        PubliclyAccessible=False,
        Tags=[{"Key": "sim2real", "Value": "true"}],
    )
    ctx.on_cleanup(lambda: _delete_instance_and_wait(rds,
        DBInstanceIdentifier=dst_id, SkipFinalSnapshot=True, DeleteAutomatedBackups=True,
    ))
    dst = _wait_instance_available(rds, dst_id, timeout_s=1800)
    dst_host, dst_port = dst["Endpoint"]["Address"], dst["Endpoint"]["Port"]
    dst_host_dial, dst_port_dial = ctx.endpoint_host(dst_host, int(dst_port))

    rows = _pg_exec_retry(dst_host_dial, dst_port_dial, "sim2real", password, "sim2real", kind,
                           "SELECT id, val FROM sim2real_pitr ORDER BY id", base_env=ctx.subprocess_env())
    # id comes back as a Python int via psycopg but as a str via the psql-CLI fallback
    # (each row is a "|"-split text line); normalize the key so the assertion below is not
    # silently vacuous under whichever SQL client this host happens to have.
    values = {str(r[0]): r[1] for r in rows} if rows else {}
    ok = values.get("1") == before_marker and "2" not in values
    if not ok:
        msg = (
            f"PITR restore did not recover the correct snapshot of data: expected only "
            f"row 1={before_marker!r}, got {values!r}"
        )
        raise AssertionError(msg)


def _default_vpc_id(ec2, *, ctx) -> str:
    vpcs = ec2.describe_vpcs(Filters=[{"Name": "vpc-id", "Values": [ctx.network().vpc_id]}])["Vpcs"]
    if not vpcs:
        raise AssertionError("no shared network VPC available to provision the RDS instance")
    return vpcs[0]["VpcId"]


def _create_subnet_group(ctx, ec2, rds, vpc_id: str) -> str:
    subnets = ec2.describe_subnets(Filters=[{"Name": "vpc-id", "Values": [vpc_id]}, {"Name": "subnet-id", "Values": ctx.network().private_subnet_ids}])["Subnets"]
    by_az: dict[str, str] = {}
    for s in subnets:
        by_az.setdefault(s["AvailabilityZone"], s["SubnetId"])
    subnet_ids = list(by_az.values())[:3]
    if len(subnet_ids) < 2:
        raise AssertionError("shared network lacks subnets in >= 2 AZs; cannot create a DB subnet group")
    name = ctx.unique_name("sim2real-rds-subnetgrp-")
    rds.create_db_subnet_group(
        DBSubnetGroupName=name, DBSubnetGroupDescription="sim2real behavioral check", SubnetIds=subnet_ids
    )
    ctx.on_cleanup(lambda: rds.delete_db_subnet_group(DBSubnetGroupName=name))
    return name


def _create_open_sg(ctx, ec2, vpc_id: str, port: int) -> str:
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


def _wait_instance_available(rds, instance_id: str, timeout_s: float) -> dict:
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
    raise AssertionError(f"instance {instance_id} did not become available within {timeout_s}s, last={last}")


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
