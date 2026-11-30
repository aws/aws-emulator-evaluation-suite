"""describe-dimension-keys-sorted-by-load-descending."""
from __future__ import annotations

import threading
import time
from datetime import datetime, timedelta, timezone

from botocore.exceptions import ClientError

from behavioral_harness import tags


CHECK = "describe-dimension-keys-sorted-by-load-descending"
GROUP = "data-plane"
SERVICES = ["pi"]

_LOAD_TABLE = "sim2real_pi_load"
_LOAD_DB = "simparitydb"
_MANAGED_TAGS = [
    {"Key": "sim2real:managed", "Value": "true"},
    {"Key": "sim2real:prefix", "Value": "sim2real-behav"},
]


# timing:real-time — metric: 60 s
@tags(
    "axis:happy-path",
    "cap:c2",
    "concern:data-plane",
    "dp:api",
    "dp:native",
    "net:private",
    "plane:data",
    "timing:real-time",
)
def run(ctx) -> None:
    """DescribeDimensionKeys returns the top-N db.wait_event keys sorted by Total descending. An
    idle instance reports no keys, so the check drives a row-lock wait and a CPU-bound BENCHMARK()
    against its own instance to get at least two differently-weighted keys to order."""
    rds = ctx.client("rds")
    pi = ctx.client("pi")
    ec2 = ctx.client("ec2")

    port = 3306
    master_password = _random_master_password()
    db_id = ctx.unique_name("sim2real-behav-pi-loaded-")

    sg_id = _open_security_group(ctx, ec2, port)
    subnet_group = ctx.unique_name("sim2real-behav-pi-sng-")
    rds.create_db_subnet_group(
        DBSubnetGroupName=subnet_group,
        DBSubnetGroupDescription="sim2real PI instance in the run's shared network",
        SubnetIds=ctx.network().private_subnet_ids,
    )
    ctx.on_cleanup(lambda: _delete_subnet_group(rds, subnet_group))

    rds.create_db_instance(
        DBInstanceIdentifier=db_id,
        DBSubnetGroupName=subnet_group,
        DBInstanceClass="db.t3.medium",
        Engine="mysql",
        MasterUsername="piadmin",
        MasterUserPassword=master_password,
        AllocatedStorage=20,
        DBName=_LOAD_DB,
        EnablePerformanceInsights=True,
        DatabaseInsightsMode="advanced",
        PerformanceInsightsRetentionPeriod=465,
        BackupRetentionPeriod=0,
        PubliclyAccessible=False,
        MultiAZ=False,
        StorageType="gp2",
        VpcSecurityGroupIds=[sg_id],
        Tags=_MANAGED_TAGS + [{"Key": "Name", "Value": db_id}],
    )

    def _cleanup_instance() -> None:
        # Poll the instance every 2 s for up to 600 s until it is gone; DeleteDBInstance is sent
        # only while it is not yet deleting (InvalidDBInstanceState: a transition must finish first).
        deadline = time.monotonic() + 600
        while True:
            try:
                status = rds.describe_db_instances(DBInstanceIdentifier=db_id)["DBInstances"][0]["DBInstanceStatus"]
                if status != "deleting":
                    rds.delete_db_instance(
                        DBInstanceIdentifier=db_id, SkipFinalSnapshot=True, DeleteAutomatedBackups=True
                    )
            except rds.exceptions.DBInstanceNotFoundFault:
                break
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "InvalidDBInstanceState":
                    raise
            if time.monotonic() >= deadline:
                raise AssertionError(f"DB instance {db_id} still present 600 s after its delete")
            time.sleep(2)
        _delete_sg(ec2, sg_id, timeout_s=120)

    # Registered up front so a failure mid-body still deletes the instance and its group; the
    # `finally` block below also waits for the deletion on the happy path.
    ctx.on_cleanup(_cleanup_instance)

    waiter = rds.get_waiter("db_instance_available")
    waiter.wait(DBInstanceIdentifier=db_id, WaiterConfig={"Delay": 2, "MaxAttempts": 900})
    desc = rds.describe_db_instances(DBInstanceIdentifier=db_id)["DBInstances"][0]
    dbi = desc["DbiResourceId"]
    endpoint = desc["Endpoint"]
    host, db_port = ctx.endpoint_host(endpoint["Address"], port)

    try:
        _generate_differentiated_load(host, db_port, "piadmin", master_password, _LOAD_DB)

        deadline = time.monotonic() + 480.0
        resp = None
        while True:
            now = datetime.now(timezone.utc)
            start = now - timedelta(minutes=15)
            resp = pi.describe_dimension_keys(
                ServiceType="RDS",
                Identifier=dbi,
                StartTime=start,
                EndTime=now,
                Metric="db.load.avg",
                GroupBy={"Group": "db.wait_event", "Limit": 10},
            )
            # PI aggregates asynchronously: wait for two keys whose totals already differ.
            if len({k.get("Total") for k in resp["Keys"]}) >= 2:
                break
            if time.monotonic() >= deadline:
                break
            time.sleep(2)

        keys = resp["Keys"]
        assert isinstance(keys, list)
        assert len(keys) >= 2, (
            "expected >=2 distinct db.wait_event dimension keys after generating concurrent "
            f"lock-contention + CPU load, got {keys!r}"
        )
        for k in keys:
            assert isinstance(k["Total"], float), f"Total must be a float, got {k!r}"
            assert "Dimensions" in k, f"key missing Dimensions: {k!r}"
        totals = [k["Total"] for k in keys]
        assert len(set(totals)) >= 2, (
            f"load generation produced no differentiated totals to order: {totals}"
        )
        assert totals == sorted(totals, reverse=True), (
            f"Keys must be sorted by Total descending, got {totals}"
        )
    finally:
        rds.delete_db_instance(
            DBInstanceIdentifier=db_id, SkipFinalSnapshot=True, DeleteAutomatedBackups=True
        )
        rds.get_waiter("db_instance_deleted").wait(
            DBInstanceIdentifier=db_id, WaiterConfig={"Delay": 2, "MaxAttempts": 900}
        )
        _delete_sg(ec2, sg_id)


# ===== helpers =====
def _random_master_password() -> str:
    """A fresh admin password per run, never a constant; the instance admits only the in-VPC runner."""
    import secrets
    import string

    alphabet = string.ascii_letters + string.digits + "!#$%^&*()-_=+[]{}<>?,.:;"
    return "".join(secrets.choice(alphabet) for _ in range(32))


def _delete_subnet_group(rds, name: str) -> None:
    """Delete the subnet group once the DB resources in it are gone (their delete is asynchronous)."""
    deadline = time.monotonic() + 120
    while True:
        try:
            rds.delete_db_subnet_group(DBSubnetGroupName=name)
            return
        except rds.exceptions.DBSubnetGroupNotFoundFault:
            return
        except rds.exceptions.InvalidDBSubnetGroupStateFault:
            if time.monotonic() > deadline:
                raise
            time.sleep(2)


def _open_security_group(ctx, ec2, port: int):
    vpc_id = ctx.network().vpc_id
    sg = ec2.create_security_group(
        GroupName=ctx.unique_name("sim2real-behav-pi-sg-"),
        Description="sim2real dedicated PI data-plane connectivity",
        VpcId=vpc_id,
        TagSpecifications=[{"ResourceType": "security-group", "Tags": _MANAGED_TAGS}],
    )
    sg_id = sg["GroupId"]
    ec2.authorize_security_group_ingress(GroupId=sg_id, IpPermissions=[ctx.private_ingress(port)])
    return sg_id


def _delete_sg(ec2, sg_id: str, timeout_s: float = 600) -> None:
    """Delete a security group, retrying DependencyViolation while a deleting instance holds it."""
    deadline = time.monotonic() + timeout_s
    while True:
        try:
            ec2.delete_security_group(GroupId=sg_id)
            return
        except ClientError as exc:
            code = exc.response.get("Error", {}).get("Code")
            if code == "InvalidGroup.NotFound":
                return
            if code != "DependencyViolation" or time.monotonic() >= deadline:
                raise
        time.sleep(2)


def _cpu_burn(host, port, user, password, dbname, duration_s: float) -> None:
    """Loop small BENCHMARK() calls for duration_s of real wall clock -- a bounded, predictable
    way to generate a CPU-bound wait_event without betting on one huge call's actual runtime."""
    import pymysql

    conn = pymysql.connect(
        host=host, port=port, user=user, password=password, database=dbname, connect_timeout=15
    )
    try:
        deadline = time.monotonic() + duration_s
        with conn.cursor() as cur:
            while time.monotonic() < deadline:
                cur.execute("SELECT BENCHMARK(3000000, MD5('sim2real-pi-load'))")
    finally:
        conn.close()


def _lock_contention(host, port, user, password, dbname, hold_s: float) -> None:
    """Hold a row lock in one session while a second session blocks on it -- a real, reliable
    lock wait_event, distinct from the CPU-bound one _cpu_burn generates concurrently."""
    import pymysql

    setup = pymysql.connect(
        host=host, port=port, user=user, password=password, database=dbname, connect_timeout=15
    )
    try:
        with setup.cursor() as cur:
            cur.execute(
                f"CREATE TABLE IF NOT EXISTS {_LOAD_TABLE} (id INT PRIMARY KEY, val INT)"
            )
            cur.execute(
                f"INSERT INTO {_LOAD_TABLE} (id, val) VALUES (1, 0) "
                "ON DUPLICATE KEY UPDATE val = val"
            )
        setup.commit()
    finally:
        setup.close()

    lock_held = threading.Event()
    release = threading.Event()
    errors: list[BaseException] = []

    def _holder() -> None:
        conn = pymysql.connect(
            host=host, port=port, user=user, password=password, database=dbname,
            connect_timeout=15,
        )
        try:
            conn.begin()
            with conn.cursor() as cur:
                cur.execute(f"SELECT val FROM {_LOAD_TABLE} WHERE id = 1 FOR UPDATE")
            lock_held.set()
            release.wait(timeout=hold_s + 30)
            conn.commit()
        except Exception as exc:  # noqa: BLE001 -- surfaced via `errors`
            errors.append(exc)
        finally:
            conn.close()

    def _waiter() -> None:
        if not lock_held.wait(timeout=30):
            return
        conn = pymysql.connect(
            host=host, port=port, user=user, password=password, database=dbname,
            connect_timeout=15,
        )
        try:
            with conn.cursor() as cur:
                # MySQL's default innodb_lock_wait_timeout (50s) is shorter than the hold this
                # check asks _holder to keep the row locked for -- without raising it, this
                # blocked UPDATE times out before the lock is ever released, and the "lock
                # wait" this thread exists to generate never actually happens.
                cur.execute("SET SESSION innodb_lock_wait_timeout = 300")
                cur.execute(f"UPDATE {_LOAD_TABLE} SET val = val + 1 WHERE id = 1")
            conn.commit()
        except Exception as exc:  # noqa: BLE001
            errors.append(exc)
        finally:
            conn.close()

    holder = threading.Thread(target=_holder)
    holder.start()
    if not lock_held.wait(timeout=30):
        release.set()
        holder.join(timeout=30)
        raise ConnectionError(
            "could not establish the row lock needed to generate a lock wait_event"
        )
    waiter = threading.Thread(target=_waiter)
    waiter.start()
    # Bounded hold with an early-exit: run the full duration unless one of the two SQL
    # sessions above has already reported a failure, in which case there is no point burning
    # the rest of the window.
    deadline = time.monotonic() + hold_s
    while time.monotonic() < deadline:
        if errors:
            break
        time.sleep(min(2.0, deadline - time.monotonic()))
    release.set()
    holder.join(timeout=60)
    waiter.join(timeout=60)
    if errors:
        raise ConnectionError(f"lock-contention load generation failed: {errors[0]!r}")


def _generate_differentiated_load(host, port, user, password, dbname) -> None:
    duration_s = 60.0
    cpu_thread = threading.Thread(
        target=_cpu_burn, args=(host, port, user, password, dbname, duration_s + 15)
    )
    cpu_thread.start()
    try:
        _lock_contention(host, port, user, password, dbname, duration_s)
    finally:
        cpu_thread.join(timeout=duration_s + 60)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
