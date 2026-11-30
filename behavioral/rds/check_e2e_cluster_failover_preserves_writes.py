"""e2e-cluster-failover-preserves-writes."""
from __future__ import annotations

import secrets
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags
from fidelity_tests_runner import RequiredToolMissing

CHECK = "e2e-cluster-failover-preserves-writes"
GROUP = "e2e"
SERVICES = ["rds"]


@tags("axis:happy-path", "cap:c2", "cap:c4", "concern:data-plane", "dp:native", "net:private", "plane:data")
def run(ctx) -> None:
    """Data committed to an Aurora cluster writer before FailoverDBCluster remains readable
    after failover completes, and the roles of writer/reader actually swap."""
    rds = ctx.client("rds")
    ec2 = ctx.client("ec2")
    kind = _sql_client_kind()
    if kind is None:
        raise RequiredToolMissing(['psycopg', 'psql'])

    vpc_id = _default_vpc_id(ec2, ctx=ctx)
    subnet_group = _create_subnet_group(ctx, ec2, rds, vpc_id)
    sg_id = _create_runner_sg(ctx, ec2, vpc_id, 5432)

    password = "S2r" + secrets.token_urlsafe(18)
    cluster_id = ctx.unique_name("sim2real-rds-cluster-")
    rds.create_db_cluster(
        DBClusterIdentifier=cluster_id,
        Engine="aurora-postgresql",
        MasterUsername="sim2real",
        MasterUserPassword=password,
        DatabaseName="sim2real",
        VpcSecurityGroupIds=[sg_id],
        DBSubnetGroupName=subnet_group,
        Tags=[{"Key": "sim2real", "Value": "true"}],
    )
    ctx.on_cleanup(lambda: _delete_cluster_and_wait(rds, DBClusterIdentifier=cluster_id, SkipFinalSnapshot=True))

    writer_id = ctx.unique_name("sim2real-rds-writer-")
    reader_id = ctx.unique_name("sim2real-rds-reader-")
    for inst_id in (writer_id, reader_id):
        rds.create_db_instance(
            DBInstanceIdentifier=inst_id,
            DBInstanceClass="db.t3.medium",
            Engine="aurora-postgresql",
            DBClusterIdentifier=cluster_id,
            PubliclyAccessible=False,
            Tags=[{"Key": "sim2real", "Value": "true"}],
        )
        ctx.on_cleanup(lambda i=inst_id: _delete_instance_and_wait(rds, DBInstanceIdentifier=i, SkipFinalSnapshot=True))

    _wait_instance_available(rds, writer_id, timeout_s=2400)
    _wait_instance_available(rds, reader_id, timeout_s=2400)
    cluster = _wait_cluster_status(rds, cluster_id, {"available"}, timeout_s=600)
    cluster_host = cluster["Endpoint"]
    cluster_port = cluster["Port"]
    cluster_host_dial, cluster_port_dial = ctx.endpoint_host(cluster_host, int(cluster_port))

    original_writer = _writer_instance_id(rds, cluster_id)

    marker = ctx.unique_name("preswrite-")
    _pg_exec_retry(cluster_host_dial, cluster_port_dial, "sim2real", password, "sim2real", kind,
                    "CREATE TABLE sim2real_failover (id INT PRIMARY KEY, val TEXT)", base_env=ctx.subprocess_env())
    _pg_exec_retry(cluster_host_dial, cluster_port_dial, "sim2real", password, "sim2real", kind,
                    f"INSERT INTO sim2real_failover (id, val) VALUES (1, '{marker}')", base_env=ctx.subprocess_env())

    rds.failover_db_cluster(DBClusterIdentifier=cluster_id)
    _wait_cluster_status(rds, cluster_id, {"failing-over"}, timeout_s=120, allow_immediate_available=True)
    _wait_cluster_status(rds, cluster_id, {"available"}, timeout_s=600)

    new_writer = _poll_until(
        lambda: _writer_instance_id(rds, cluster_id),
        lambda w: w is not None and w != original_writer,
        timeout_s=300, interval_s=10,
    )
    assert new_writer != original_writer, "writer role did not move to the other cluster member after failover"

    rows = _pg_exec_retry(cluster_host_dial, cluster_port_dial, "sim2real", password, "sim2real", kind,
                           "SELECT val FROM sim2real_failover WHERE id = 1", base_env=ctx.subprocess_env())
    got = rows[0][0] if rows else None
    if got != marker:
        msg = f"data committed before failover missing on new writer: expected {marker!r}, got {got!r}"
        raise AssertionError(msg)


def _default_vpc_id(ec2, *, ctx) -> str:
    vpcs = ec2.describe_vpcs(Filters=[{"Name": "vpc-id", "Values": [ctx.network().vpc_id]}])["Vpcs"]
    if not vpcs:
        raise AssertionError(f"the run's shared network {ctx.network().vpc_id} is not visible")
    return vpcs[0]["VpcId"]


def _create_subnet_group(ctx, ec2, rds, vpc_id: str) -> str:
    subnets = ec2.describe_subnets(Filters=[
        {"Name": "vpc-id", "Values": [vpc_id]},
        {"Name": "subnet-id", "Values": ctx.network().private_subnet_ids},
    ])["Subnets"]
    by_az: dict[str, str] = {}
    for s in subnets:
        by_az.setdefault(s["AvailabilityZone"], s["SubnetId"])
    subnet_ids = list(by_az.values())[:3]
    if len(subnet_ids) < 2:
        raise AssertionError("shared network lacks private subnets in >= 2 AZs; cannot create a DB subnet group")
    name = ctx.unique_name("sim2real-rds-subnetgrp-")
    rds.create_db_subnet_group(
        DBSubnetGroupName=name, DBSubnetGroupDescription="sim2real behavioral check", SubnetIds=subnet_ids,
        Tags=[{"Key": "sim2real", "Value": "true"}],
    )
    ctx.on_cleanup(lambda: _retry_busy(
        lambda: rds.delete_db_subnet_group(DBSubnetGroupName=name),
        ("InvalidDBSubnetGroupStateFault",), gone=("DBSubnetGroupNotFoundFault",)))
    return name


def _create_runner_sg(ctx, ec2, vpc_id: str, port: int) -> str:
    """A security group admitting only the in-VPC runner on TCP ``port``."""
    name = ctx.unique_name("sim2real-rds-sg-")
    sg_id = ec2.create_security_group(
        GroupName=name, Description="sim2real rds behavioral check", VpcId=vpc_id,
        TagSpecifications=[{"ResourceType": "security-group", "Tags": [{"Key": "sim2real", "Value": "true"}]}],
    )["GroupId"]
    ctx.on_cleanup(lambda: _retry_busy(
        lambda: ec2.delete_security_group(GroupId=sg_id), ("DependencyViolation",), gone=("InvalidGroup.NotFound",)))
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


def _wait_cluster_status(rds, cluster_id: str, target_statuses: set[str], timeout_s: float,
                          allow_immediate_available: bool = False) -> dict:
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        cluster = rds.describe_db_clusters(DBClusterIdentifier=cluster_id)["DBClusters"][0]
        last = cluster["Status"]
        if last in target_statuses:
            return cluster
        if allow_immediate_available and last == "available":
            return cluster
        time.sleep(5)
    raise AssertionError(f"cluster {cluster_id} did not reach {target_statuses} within {timeout_s}s, last={last}")


def _writer_instance_id(rds, cluster_id: str) -> str | None:
    cluster = rds.describe_db_clusters(DBClusterIdentifier=cluster_id)["DBClusters"][0]
    for member in cluster["DBClusterMembers"]:
        if member["IsClusterWriter"]:
            return member["DBInstanceIdentifier"]
    return None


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
    _retry_busy(lambda: rds.delete_db_instance(**kwargs), ("InvalidDBInstanceState",), gone=("DBInstanceNotFound",))
    rds.get_waiter("db_instance_deleted").wait(
        DBInstanceIdentifier=kwargs["DBInstanceIdentifier"], WaiterConfig={"Delay": 2, "MaxAttempts": 600}
    )


def _delete_cluster_and_wait(rds, **kwargs) -> None:
    """Delete a DB cluster and wait until it is gone, so the teardowns after it succeed."""
    _retry_busy(
        lambda: rds.delete_db_cluster(**kwargs), ("InvalidDBClusterStateFault",), gone=("DBClusterNotFoundFault",)
    )
    rds.get_waiter("db_cluster_deleted").wait(
        DBClusterIdentifier=kwargs["DBClusterIdentifier"], WaiterConfig={"Delay": 2, "MaxAttempts": 600}
    )


def _retry_busy(fn, busy, *, gone=(), timeout_s=900.0):
    """Run a teardown call, retrying every 2 s while AWS answers a busy code; a gone code is done."""
    deadline = time.monotonic() + timeout_s
    while True:
        try:
            return fn()
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code in gone:
                return None
            if code not in busy or time.monotonic() >= deadline:
                raise
        time.sleep(2)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
