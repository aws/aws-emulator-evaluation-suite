"""redshift-sql-connectivity."""

from __future__ import annotations

import functools
import secrets
import time

from botocore.exceptions import ClientError


from behavioral_harness import tags
from fidelity_tests_runner import RequiredToolMissing


_THROTTLE = (
    "Throttling",
    "ThrottlingException",
    "RequestLimitExceeded",
    "TooManyRequestsException",
    "SlowDown",
)


# Marks a data-plane failure: the control plane accepted the statement but the engine did
# not do the work.
DATAPLANE_MARKER = "DATAPLANE_UNIMPLEMENTED"


def _dp_fail(msg: str) -> None:
    """Raise a native data-plane fidelity failure."""
    raise AssertionError(f"{DATAPLANE_MARKER}: {msg}")


def _code_of(exc):
    if isinstance(exc, ClientError):
        return exc.response["Error"]["Code"]
    return f"EXC:{type(exc).__name__}"


def _retrying(fn, attempts=6, delay_s=5.0):
    """Call *fn*, retrying only on API throttling (a rate limit is infrastructure
    noise under parallel runs, not a behavioral observation)."""
    last = None
    for attempt in range(attempts):
        try:
            return fn()
        except ClientError as exc:
            if _code_of(exc) not in _THROTTLE:
                raise
            last = exc
            time.sleep(delay_s * (attempt + 1))
    raise last


def _err(fn):
    """Call *fn*; return the AWS error code, or "OK" if it succeeded."""
    try:
        _retrying(fn)
    except Exception as exc:  # noqa: BLE001 - behavioral probe of error semantics
        return _code_of(exc)
    return "OK"


def _probe_codes(cases):
    """{label: callable} -> {label: error-code-or-"OK"}; never raises."""
    return {label: _err(fn) for label, fn in cases.items()}


def _wait_until(probe, done, timeout_s=600, interval_s=15, what="condition"):
    deadline = time.time() + timeout_s
    while True:
        observed = probe()
        if done(observed):
            return observed
        if time.time() >= deadline:
            raise AssertionError(
                f"timed out after {timeout_s}s waiting for {what}; last observed={observed!r}"
            )
        time.sleep(interval_s)


# large-instance: last-resort fallback; the first orderable type in this order is used, so smaller types win
NODE_TYPE_PREFERENCE = ("dc2.large", "ra3.large", "ra3.xlplus", "dc2.8xlarge", "ra3.4xlarge")
ADMIN_USERNAME = "adminuser"
ADMIN_PASSWORD = "S2r" + secrets.token_hex(12)
PARAM_FAMILY = "redshift-1.0"
_NOT_FOUND_CLUSTER = ("ClusterNotFound", "ClusterNotFoundFault")


def _node_type(rs, cluster_type="single-node"):
    """Cheapest orderable node type for *cluster_type* in this region."""
    available = []
    marker = None
    while True:
        kwargs = {"MaxRecords": 100}
        if marker:
            kwargs["Marker"] = marker
        resp = rs.describe_orderable_cluster_options(**kwargs)
        for opt in resp.get("OrderableClusterOptions", []):
            if opt.get("ClusterType") != cluster_type:
                continue
            nt = opt.get("NodeType")
            if nt and nt not in available:
                available.append(nt)
        marker = resp.get("Marker")
        if not marker:
            break
    chosen = next((nt for nt in NODE_TYPE_PREFERENCE if nt in available), None)
    if chosen is None:
        if not available:
            raise AssertionError(f"no orderable {cluster_type} options in this region")
        chosen = sorted(available)[0]
    return chosen


def _cluster_params(rs, cluster_id, **overrides):
    params = dict(
        ClusterIdentifier=cluster_id,
        NodeType=_node_type(rs),
        MasterUsername=ADMIN_USERNAME,
        MasterUserPassword=ADMIN_PASSWORD,
        ClusterType="single-node",
        DBName="devdb",
        PubliclyAccessible=False,
        # Encrypted at rest, as a customer would configure it.
        Encrypted=True,
        # RA3 node types refuse retention 0, so use the 1-day minimum.
        AutomatedSnapshotRetentionPeriod=1,
        Tags=[{"Key": "sim2real-behavioral", "Value": "true"}],
    )
    params.update(overrides)
    return params


def _describe_cluster(rs, cluster_id):
    resp = _retrying(lambda: rs.describe_clusters(ClusterIdentifier=cluster_id))
    clusters = resp.get("Clusters", [])
    return clusters[0] if clusters else None


def _cluster_status(rs, cluster_id):
    try:
        cluster = _describe_cluster(rs, cluster_id)
    except ClientError as exc:
        if _code_of(exc) in _NOT_FOUND_CLUSTER:
            return None
        raise
    return cluster["ClusterStatus"] if cluster else None


def _wait_for_cluster_status(rs, cluster_id, target_statuses, timeout_s=600, interval_s=15):
    targets = {target_statuses} if isinstance(target_statuses, str) else set(target_statuses)
    return _wait_until(
        lambda: _cluster_status(rs, cluster_id),
        lambda s: s in targets,
        timeout_s=timeout_s,
        interval_s=interval_s,
        what=f"cluster {cluster_id} status in {sorted(str(t) for t in targets)}",
    )


def _wait_for_cluster_available(rs, cluster_id, timeout_s=600):
    terminal = {
        "available",
        "incompatible-network",
        "incompatible-parameters",
        "incompatible-hsm",
        "insufficient-capacity",
        "hardware-failure",
        None,
    }
    status = _wait_for_cluster_status(rs, cluster_id, terminal, timeout_s=timeout_s)
    assert status == "available", (
        f"cluster {cluster_id} reached terminal state {status!r}, expected 'available'"
    )
    return status


def _wait_for_cluster_gone(rs, cluster_id, timeout_s=420, interval_s=15):
    return _wait_until(
        lambda: _cluster_status(rs, cluster_id),
        lambda s: s is None,
        timeout_s=timeout_s,
        interval_s=interval_s,
        what=f"cluster {cluster_id} to disappear",
    )


def _delete_until_free(delete, busy_code, gone_codes, timeout_s):
    """Teardown delete: done on a gone code; busy_code (still creating, or a dependency still
    being released) is retried every 2 s to the deadline, and every other error raises."""
    deadline = time.time() + timeout_s
    while True:
        try:
            delete()
            return
        except ClientError as exc:
            if _code_of(exc) in gone_codes:
                return
            if _code_of(exc) != busy_code or time.time() >= deadline:
                raise
        time.sleep(2)


def _open_security_group(ctx, ec2, name, port):
    """Create a security group in the shared network admitting only the in-VPC runner on *port*."""
    sg_id = ec2.create_security_group(
        GroupName=name,
        Description="sim2real redshift data-plane connectivity",
        VpcId=ctx.network().vpc_id,
        TagSpecifications=[{
            "ResourceType": "security-group",
            "Tags": [{"Key": "Name", "Value": name}],
        }],
    )["GroupId"]
    ec2.authorize_security_group_ingress(GroupId=sg_id, IpPermissions=[ctx.private_ingress(port)])
    return sg_id


def _cluster_subnet_group(ctx, rs):
    """A cluster subnet group over the shared network's private subnets, deleted once free."""
    name = ctx.unique_name("sim2real-rs-subnets-").lower()
    rs.create_cluster_subnet_group(
        ClusterSubnetGroupName=name,
        Description="sim2real shared network",
        SubnetIds=ctx.network().private_subnet_ids,
    )
    ctx.on_cleanup(lambda: _delete_until_free(
        lambda: rs.delete_cluster_subnet_group(ClusterSubnetGroupName=name),
        "InvalidClusterSubnetGroupStateFault", ("ClusterSubnetGroupNotFoundFault",), 900,
    ))
    return name


_DP_TABLE = "sim2real_behav_dp"


def _pg_roundtrip_driver(host, port, user, password, dbname):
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
        cur.execute(f"CREATE TABLE IF NOT EXISTS {_DP_TABLE} (id INT, val VARCHAR(64))")
        cur.execute(f"INSERT INTO {_DP_TABLE} (id, val) VALUES (1, 'sim2real')")
        cur.execute(f"SELECT val FROM {_DP_TABLE} WHERE id = 1")
        assert cur.fetchone()[0] == "sim2real", "row did not round-trip"
        cur.close()
    finally:
        conn.close()


def _pg_roundtrip_cli(host, port, user, password, dbname, *, base_env):
    import subprocess

    env = dict(base_env, PGPASSWORD=password, PGCONNECT_TIMEOUT="15")
    sql = (
        "SELECT 1;"
        f"CREATE TABLE IF NOT EXISTS {_DP_TABLE} (id INT, val VARCHAR(64));"
        f"INSERT INTO {_DP_TABLE} (id, val) VALUES (1, 'sim2real');"
        f"SELECT val FROM {_DP_TABLE} WHERE id = 1;"
    )
    proc = subprocess.run(
        ["psql", "-h", str(host), "-p", str(port), "-U", user, "-d", dbname,
         "-v", "ON_ERROR_STOP=1", "-t", "-A", "-c", sql],
        env=env, capture_output=True, text=True, timeout=60,
    )
    # stderr is psql's, so it can itself say "Connection refused" / "timeout expired"; marked,
    # because reaching here means psql ran and the target's data plane answered wrongly.
    if proc.returncode != 0:
        _dp_fail(f"psql failed: {proc.stderr[-500:]}")
    if "sim2real" not in proc.stdout:
        _dp_fail(f"expected round-tripped value, got {proc.stdout!r}")


def _redshift_sql_roundtrip(host, port, user, password, dbname, *, budget_s=180, base_env):
    """Round-trip preferring psycopg, then psql, else Skip. Retries connects."""
    import shutil

    try:
        import psycopg  # noqa: F401

        path, run_rt = "driver:psycopg", _pg_roundtrip_driver
    except ImportError:
        if shutil.which("psql"):
            path, run_rt = "cli:psql", functools.partial(_pg_roundtrip_cli, base_env=base_env)
        else:
            raise RequiredToolMissing(['psycopg', 'psql'])

    deadline = time.time() + budget_s
    last_exc = None
    while True:
        try:
            run_rt(host, port, user, password, dbname)
            return path
        except AssertionError:
            raise
        except Exception as exc:  # noqa: BLE001 — connection warm-up, retry
            last_exc = exc
            if time.time() >= deadline:
                # The retry budget is what separates "warming up" from "not there": having spent it,
                # this is the target's data plane failing, not our environment.
                raise AssertionError(
                    f"{DATAPLANE_MARKER}: could not complete SQL round-trip to redshift "
                    f"{host}:{port} within {budget_s}s via {path}: {last_exc!r}"
                ) from last_exc
            time.sleep(2)


CHECK = "redshift-sql-connectivity"
GROUP = 'cluster-lifecycle'
SERVICES = ['redshift']

@tags("axis:happy-path", "cap:c3", "cap:c4", "concern:data-plane", "dp:native", "net:private", "plane:data")
def run(ctx) -> None:
    """A single-node cluster, once available, accepts a real SQL connection on its endpoint
    (Redshift speaks the PG wire protocol) and runs SELECT 1 + create/insert/select."""
    rs = ctx.client("redshift")
    ec2 = ctx.client("ec2")

    # Fail fast (skip) before provisioning if no PG client is available at all.
    import shutil as _shutil

    try:
        import psycopg  # noqa: F401
    except ImportError:
        if not _shutil.which("psql"):
            raise RequiredToolMissing(['psycopg', 'psql'])

    sg_id = _open_security_group(ctx, ec2, ctx.unique_name("sim2real-behav-sg-"), 5439)
    ctx.on_cleanup(lambda: _delete_until_free(
        lambda: ec2.delete_security_group(GroupId=sg_id),
        "DependencyViolation", ("InvalidGroup.NotFound",), 600,
    ))
    subnet_group = _cluster_subnet_group(ctx, rs)
    cluster_id = ctx.unique_name("sim2real-behav-rs-sql-")
    ctx.on_cleanup(lambda: _delete_until_free(
        lambda: rs.delete_cluster(ClusterIdentifier=cluster_id, SkipFinalClusterSnapshot=True),
        "InvalidClusterState", _NOT_FOUND_CLUSTER, 240,
    ))
    rs.create_cluster(**_cluster_params(
        rs,
        cluster_id,
        VpcSecurityGroupIds=[sg_id],
        ClusterSubnetGroupName=subnet_group,
    ))
    _wait_for_cluster_available(rs, cluster_id, timeout_s=900)

    cluster = _describe_cluster(rs, cluster_id)
    endpoint = cluster["Endpoint"]
    assert endpoint.get("Address"), "available cluster has no endpoint address"

    _redshift_sql_roundtrip(
        *ctx.endpoint_host(endpoint["Address"], endpoint["Port"]),
        ADMIN_USERNAME,
        ADMIN_PASSWORD,
        cluster.get("DBName") or "devdb", base_env=ctx.subprocess_env(),
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
