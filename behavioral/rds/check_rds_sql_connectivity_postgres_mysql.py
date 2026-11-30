"""rds-sql-connectivity-postgres-mysql."""
from __future__ import annotations

import functools
import time

from botocore.exceptions import ClientError


from behavioral_harness import tags

CHECK = "rds-sql-connectivity-postgres-mysql"
GROUP = 'e2e_workflows'
SERVICES = ['rds']

_DP_TABLE = "sim2real_behav_dp"

_DP_DB = "simparitydb"

_MANAGED_TAGS = [
    {"Key": "sim2real:managed", "Value": "true"},
    {"Key": "sim2real:prefix", "Value": "sim2real-behav"},
]


def _cli_available(binary: str) -> bool:
    import shutil

    return shutil.which(binary) is not None

def _probe_sql_client(engine: str) -> None:
    """Before provisioning, confirm a client exists for *engine*.

    A missing driver and CLI is the runner's own gap, not the target's: let ``ImportError``
    propagate rather than failing the check (RF-H4).
    """
    import importlib

    driver, cli = ("psycopg", "psql") if engine == "postgres" else ("pymysql", "mysql")
    try:
        importlib.import_module(driver)
    except ImportError as exc:
        if not _cli_available(cli):
            raise ImportError(
                f"no SQL driver for {engine}: neither {driver} importable nor {cli} on PATH"
            ) from exc

def _pg_roundtrip_driver(host, port, user, password, dbname) -> None:
    """SELECT 1 + create/insert/select via psycopg. Raises ImportError if absent."""
    import psycopg  # noqa: F401 — import is the capability probe

    conn = psycopg.connect(
        host=host, port=int(port), user=user, password=password,
        dbname=dbname, connect_timeout=15,
        cursor_factory=psycopg.ClientCursor,
    )
    try:
        conn.autocommit = True
        cur = conn.cursor()
        cur.execute("SELECT 1")
        assert cur.fetchone()[0] == 1, "SELECT 1 did not return 1"
        cur.execute(f"CREATE TABLE IF NOT EXISTS {_DP_TABLE} (id INT PRIMARY KEY, val TEXT)")
        # Idempotent write: a retry / reused DB must not duplicate-key (which would surface as a
        # spurious connect-warmup failure), so upsert instead of a bare INSERT.
        cur.execute(
            f"INSERT INTO {_DP_TABLE} (id, val) VALUES (1, 'sim2real') "
            "ON CONFLICT (id) DO UPDATE SET val = EXCLUDED.val"
        )
        cur.execute(f"SELECT val FROM {_DP_TABLE} WHERE id = 1")
        assert cur.fetchone()[0] == "sim2real", "row did not round-trip"
        cur.close()
    finally:
        conn.close()

def _mysql_roundtrip_driver(host, port, user, password, dbname) -> None:
    """SELECT 1 + create/insert/select via pymysql. Raises ImportError if absent."""
    import pymysql

    conn = pymysql.connect(
        host=host, port=int(port), user=user, password=password,
        database=dbname, connect_timeout=15,
    )
    try:
        with conn.cursor() as cur:
            cur.execute("SELECT 1")
            assert cur.fetchone()[0] == 1, "SELECT 1 did not return 1"
            cur.execute(f"CREATE TABLE IF NOT EXISTS {_DP_TABLE} (id INT PRIMARY KEY, val VARCHAR(64))")
            # Idempotent write (see _pg_roundtrip_driver): a retry / reused DB must not duplicate-key.
            cur.execute(
                f"INSERT INTO {_DP_TABLE} (id, val) VALUES (1, 'sim2real') "
                "ON DUPLICATE KEY UPDATE val = VALUES(val)"
            )
            cur.execute(f"SELECT val FROM {_DP_TABLE} WHERE id = 1")
            assert cur.fetchone()[0] == "sim2real", "row did not round-trip"
        conn.commit()
    finally:
        conn.close()

def _pg_roundtrip_cli(host, port, user, password, dbname, *, base_env) -> None:
    """Same round-trip via the psql CLI. Raises AssertionError on failure."""
    import subprocess

    env = dict(base_env, PGPASSWORD=password, PGCONNECT_TIMEOUT="15")
    sql = (
        "SELECT 1;"
        f"CREATE TABLE IF NOT EXISTS {_DP_TABLE} (id INT PRIMARY KEY, val TEXT);"
        f"INSERT INTO {_DP_TABLE} (id, val) VALUES (1, 'sim2real') "
        "ON CONFLICT (id) DO UPDATE SET val = EXCLUDED.val;"
        f"SELECT val FROM {_DP_TABLE} WHERE id = 1;"
    )
    proc = subprocess.run(
        ["psql", "-h", str(host), "-p", str(port), "-U", user, "-d", dbname,
         "-v", "ON_ERROR_STOP=1", "-t", "-A", "-c", sql],
        env=env, capture_output=True, text=True, timeout=60,
    )
    # Non-zero exit = could not connect/execute -> RETRYABLE warm-up. It must NOT be an
    # AssertionError: _sql_roundtrip_with_retry reads AssertionError as "connected but served wrong
    # data" and re-raises immediately, never using the connect budget on a warming endpoint.
    if proc.returncode != 0:
        raise ConnectionError(f"psql failed: {proc.stderr[-500:]}")
    assert "sim2real" in proc.stdout, f"expected round-tripped value in psql output: {proc.stdout!r}"

def _mysql_roundtrip_cli(host, port, user, password, dbname, *, base_env) -> None:
    """Same round-trip via the mysql CLI. Raises AssertionError on failure."""
    import subprocess

    sql = (
        "SELECT 1;"
        f"CREATE TABLE IF NOT EXISTS {_DP_TABLE} (id INT PRIMARY KEY, val VARCHAR(64));"
        f"INSERT INTO {_DP_TABLE} (id, val) VALUES (1, 'sim2real') "
        "ON DUPLICATE KEY UPDATE val = VALUES(val);"
        f"SELECT val FROM {_DP_TABLE} WHERE id = 1;"
    )
    # MYSQL_PWD, not -p<password>: a CLI password is visible to any local user via `ps` and makes
    # mysql warn on stderr. (psql already uses PGPASSWORD for the same reason.)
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
    """Run the SQL round-trip for *engine*, preferring the Python driver, then the CLI.
    Retries connection errors (endpoint/SG warm-up).

    Returns a short label of the path taken (for observability in the report).
    """
    if engine == "postgres":
        driver_fn, cli_fn, cli_bin, driver_name = (
            _pg_roundtrip_driver, functools.partial(_pg_roundtrip_cli, base_env=base_env), "psql", "psycopg",
        )
    else:  # mysql
        driver_fn, cli_fn, cli_bin, driver_name = (
            _mysql_roundtrip_driver, functools.partial(_mysql_roundtrip_cli, base_env=base_env), "mysql", "pymysql",
        )

    # Choose the connectivity path once, up front.
    try:
        import importlib

        importlib.import_module(driver_name)
        path, sql_run = f"driver:{driver_name}", driver_fn
    except ImportError as exc:
        if _cli_available(cli_bin):
            path, sql_run = f"cli:{cli_bin}", cli_fn
        else:
            # Neither the driver nor the CLI is on this runner: its own gap, not the target's
            # (RF-H4) -- _probe_sql_client already checked this before provisioning, so reaching
            # here means the runner's capability changed mid-run.
            raise ImportError(
                f"no SQL driver for {engine}: neither {driver_name} importable nor "
                f"{cli_bin} on PATH"
            ) from exc

    deadline = time.monotonic() + budget_s
    last_exc: Exception | None = None
    while True:
        try:
            sql_run(host, port, user, password, dbname)
            return path
        except AssertionError:
            raise
        except Exception as exc:  # noqa: BLE001 — connection warm-up, retry
            last_exc = exc
            if time.monotonic() >= deadline:
                raise AssertionError(
                    f"could not complete SQL round-trip to {engine} endpoint "
                    f"{host}:{port} within {budget_s}s via {path}: {last_exc!r}"
                ) from last_exc
            time.sleep(2)

def _run_vpc_id(ctx, ec2):
    """The run's own shared network, not the account's default VPC (RF-E3/RF-E6)."""
    vpc_id = ctx.network().vpc_id
    vpcs = ec2.describe_vpcs(Filters=[{"Name": "vpc-id", "Values": [vpc_id]}]).get("Vpcs", [])
    if not vpcs:
        raise AssertionError(f"the run's shared network {vpc_id} is not visible")
    return vpcs[0]["VpcId"]

def _delete_subnet_group(rds, name):
    """Delete a DB subnet group, retrying while an instance delete has not yet released it."""
    deadline = time.monotonic() + 600
    while True:
        try:
            rds.delete_db_subnet_group(DBSubnetGroupName=name)
            return
        except ClientError as exc:
            if exc.response.get("Error", {}).get("Code") == "DBSubnetGroupNotFoundFault":
                return
            if time.monotonic() >= deadline:
                raise
        time.sleep(20)

def _network_db_subnet_group(ctx, rds):
    """A DB subnet group over the run's own shared network, not the account's default VPC."""
    name = ctx.unique_name("sim2real-behav-dbsg-")
    rds.create_db_subnet_group(
        DBSubnetGroupName=name,
        DBSubnetGroupDescription="sim2real RDS data-plane connectivity",
        SubnetIds=ctx.network().private_subnet_ids,
        Tags=_MANAGED_TAGS,
    )
    ctx.on_cleanup(lambda: _delete_subnet_group(rds, name))
    return name

def _delete_sg(ec2, sg_id):
    """Delete a security group, retrying while it is still attached to a deleting instance."""
    deadline = time.monotonic() + 600
    while True:
        try:
            ec2.delete_security_group(GroupId=sg_id)
            return
        except ClientError as exc:
            if exc.response.get("Error", {}).get("Code") == "InvalidGroup.NotFound":
                return
            if time.monotonic() >= deadline:
                raise
        time.sleep(20)

def _random_master_password() -> str:
    """A fresh admin password per run.

    The DB sits in the shared network's private subnets and its security group admits only the
    in-VPC runner; a password committed to the repo would still be public knowledge.

    RDS accepts printable ASCII except '/', '@', '"' and space.
    """
    import secrets
    import string

    alphabet = string.ascii_letters + string.digits + "!#$%^&*()-_=+[]{}<>?,.:;"
    return "".join(secrets.choice(alphabet) for _ in range(32))


def _open_security_group(ctx, port):
    """Create a VPC security group admitting only the in-VPC runner on TCP *port*."""
    ec2 = ctx.client("ec2")
    vpc_id = _run_vpc_id(ctx, ec2)
    sg = ec2.create_security_group(
        GroupName=ctx.unique_name("sim2real-behav-sg-"),
        Description="sim2real RDS data-plane connectivity",
        VpcId=vpc_id,
        TagSpecifications=[{"ResourceType": "security-group", "Tags": _MANAGED_TAGS}],
    )
    sg_id = sg["GroupId"]
    ctx.on_cleanup(lambda: _delete_sg(ec2, sg_id))
    ec2.authorize_security_group_ingress(GroupId=sg_id, IpPermissions=[ctx.private_ingress(port)])
    return sg_id

def _default_engine_version(rds, engine):
    try:
        versions = rds.describe_db_engine_versions(
            Engine=engine, DefaultOnly=True
        ).get("DBEngineVersions", [])
        return versions[0]["EngineVersion"] if versions else None
    except ClientError:
        return None

@tags("axis:happy-path", "cap:c3", "cap:c4", "concern:data-plane", "dp:native", "net:private", "plane:data")
def run(ctx) -> None:
    """Provision a db.t3.micro for postgres and mysql, then open a real SQL connection to each
    endpoint and round-trip a row through it. A failure to complete the native SQL round-trip
    fails the check, never a skip.
    """
    rds = ctx.client("rds")
    # Provisioning is expensive (two live db.t3.micro instances, ~10-15 min each) and runs
    # anyway: a backend that boots an RDS control plane but can't serve SQL must be SCORED,
    # not skipped.

    # Fail fast, before provisioning, if no SQL client is available at all.
    for _eng in ("postgres", "mysql"):
        _probe_sql_client(_eng)

    engines = {
        "postgres": {"port": 5432, "version": _default_engine_version(rds, "postgres") or "16.4"},
        "mysql": {"port": 3306, "version": _default_engine_version(rds, "mysql") or "8.0"},
    }

    # One fresh credential per run — never a repo-committed constant.
    master_password = _random_master_password()

    # A subnet group over the run's own shared network: create_db_instance with none falls back
    # to the account's default VPC, which would put the instance in a different VPC than the
    # security group created in the run's network (RF-E3/RF-E6).
    subnet_group = _network_db_subnet_group(ctx, rds)

    # Create both instances first so provisioning overlaps.
    instances: dict[str, str] = {}
    for engine, spec in engines.items():
        # A security group admitting the runner, so it can reach the endpoint on every target.
        sg_id = _open_security_group(ctx, spec["port"])
        inst_id = ctx.unique_name("sim2real-behav-inst-")
        create_kwargs: dict = dict(
            DBInstanceIdentifier=inst_id,
            Engine=engine,
            EngineVersion=spec["version"],
            DBInstanceClass="db.t3.micro",
            AllocatedStorage=20,
            MasterUsername="sim2real",
            MasterUserPassword=master_password,
            DBSubnetGroupName=subnet_group,
            BackupRetentionPeriod=0,
            DBName=_DP_DB,
            PubliclyAccessible=False,
            Tags=_MANAGED_TAGS,  # tagged so a leaked instance is still findable by its tags
        )
        if sg_id:
            create_kwargs["VpcSecurityGroupIds"] = [sg_id]
        rds.create_db_instance(**create_kwargs)
        instances[engine] = inst_id

    # Register the heavy-resource teardown only after BOTH creates are issued and both
    # security groups' cleanups are already registered (above). Cleanups run in reverse
    # registration order, so this makes both fast, async delete_db_instance calls run FIRST
    # within the engine's 60s cleanup budget, before either security group's up-to-600s
    # DependencyViolation retry loop (_delete_sg) can exhaust that budget and starve the
    # other engine's instance delete.
    for engine, inst_id in instances.items():
        ctx.on_cleanup(
            lambda i=inst_id: rds.delete_db_instance(
                DBInstanceIdentifier=i, SkipFinalSnapshot=True, DeleteAutomatedBackups=True
            )
        )

    # ONE shared wall-clock budget for the whole "both available" phase: both instances were
    # created up front so their provisioning overlaps — a per-instance budget would SUM and
    # blow the check wrapper timeout.
    avail_deadline = time.monotonic() + 1200
    conn_budget = 180
    # Terminal states a DB never recovers from — stop polling immediately instead of waiting
    # out the whole budget. RDS reports these; an emulator that accepts create_db_instance
    # but lands the instance in one of them (e.g. a backend engine that failed to boot) has
    # already lost — the data plane will never come up.
    _TERMINAL_BAD = {
        "failed", "error", "incompatible-parameters", "incompatible-restore",
        "incompatible-network", "incompatible-option-group", "inaccessible-encryption-credentials",
    }
    for engine, inst_id in instances.items():
        status = None
        # Poll at least ONCE even if the shared window is already spent, so an instance that IS
        # available is never reported as a timeout purely because an earlier engine used the budget.
        while True:
            status = rds.describe_db_instances(DBInstanceIdentifier=inst_id)[
                "DBInstances"
            ][0]["DBInstanceStatus"]
            if status == "available":
                break
            if status in _TERMINAL_BAD:
                break  # dead — fall through to the failure handling below
            if time.monotonic() >= avail_deadline:
                break
            time.sleep(2)
        if status != "available":
            reached = f"(reached terminal state {status!r})" if status in _TERMINAL_BAD \
                else "did not reach 'available' in time"
            raise AssertionError(f"DB instance {inst_id} ({engine}) {reached}")
        inst = rds.describe_db_instances(DBInstanceIdentifier=inst_id)["DBInstances"][0]
        endpoint = inst.get("Endpoint") or {}
        addr = endpoint.get("Address")
        # Port via .get() too: an 'available' DB with an Address but no Port fails here rather
        # than with a KeyError.
        port = endpoint.get("Port")
        if not addr or not port:
            raise AssertionError(f"{engine} instance {inst_id} reports no endpoint address/port")
        addr, port = ctx.endpoint_host(addr, port)
        # The round-trip must NOT bill its time to the shared availability window (below).
        rt_start = time.monotonic()
        try:
            _sql_roundtrip_with_retry(
                engine, addr, port, "sim2real", master_password,
                _DP_DB, budget_s=conn_budget, base_env=ctx.subprocess_env(),
            )
        finally:
            # Credit the round-trip's wall-clock back to the shared availability deadline: the
            # window exists to cover OVERLAPPING provisioning of both instances, so charging it
            # for connect time would starve the next engine's poll and report an available DB as
            # "did not reach 'available' in time".
            avail_deadline += time.monotonic() - rt_start


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
