"""get-cluster-credentials-with-iam-federation."""
from __future__ import annotations

import functools
import secrets
import time
from datetime import datetime, timedelta, timezone

from behavioral_harness import tags
from fidelity_tests_runner import RequiredToolMissing

CHECK = "get-cluster-credentials-with-iam-federation"
GROUP = "data-plane"
SERVICES = ["redshift"]

# Prefixes a failure in which the minted credentials look well-formed but never authenticate.
DATAPLANE_MARKER = "DATAPLANE_UNIMPLEMENTED"

_DP_TABLE = "sim2real_iamfed_dp"


@tags("axis:happy-path", "cap:c3", "cap:c4", "concern:data-plane", "concern:representation", "dp:native", "net:private", "plane:data")
def run(ctx) -> None:
    """GetClusterCredentialsWithIAM issues a DB user mapped to the caller's IAM identity with an
    expiry bounded by DurationSeconds, and the minted DbUser/DbPassword authenticate over the
    Postgres wire protocol and execute SQL on the cluster."""
    _require_sql_client()

    redshift = ctx.client("redshift")
    cluster = _create_available_cluster(ctx)

    before = datetime.now(timezone.utc)
    resp = redshift.get_cluster_credentials_with_iam(
        ClusterIdentifier=cluster["id"], DbName="dev", DurationSeconds=900
    )
    after = datetime.now(timezone.utc)

    assert resp["DbUser"], "expected a DbUser name mapped 1:1 to the caller's IAM identity"
    assert resp["DbPassword"], "expected a temporary DbPassword"
    expiration = resp["Expiration"]
    # Expiration must fall within the requested 900s window, measured from either side of the call.
    assert before + timedelta(seconds=890) <= expiration <= after + timedelta(seconds=910), (
        f"Expiration {expiration} not within the requested 900s window "
        f"({before} .. {after})"
    )

    # Independent terminal read at the destination: open a real Postgres-wire session with
    # exactly the minted DbUser/DbPassword and run SQL through it. This is the consequence that
    # "usable credentials" actually means -- the API's own 200 response is not the verdict.
    _sql_roundtrip(
        *ctx.endpoint_host(cluster["host"], cluster["port"]), resp["DbUser"], resp["DbPassword"], base_env=ctx.subprocess_env()
    )


# ===== helpers =====

def _require_sql_client() -> None:
    """Fail fast, before provisioning: an emulator response can't be graded for usability
    without a real client to test it with, and provisioning a cluster to find that out wastes
    ~10 minutes and real spend."""
    import shutil

    try:
        import psycopg  # noqa: F401
    except ImportError:
        if not shutil.which("psql"):
            raise RequiredToolMissing(['psycopg', 'psql'])


_NODE_TYPE_PREFERENCE = ("dc2.large", "ra3.large", "ra3.xlplus")


def _node_type(redshift, cluster_type: str = "single-node") -> str:
    """Cheapest orderable node type for *cluster_type* in this account/region: node-type
    availability is account- and region-dependent (a fresh account may not orderable dc2.large
    at all), so it must be read from the account rather than pinned."""
    available: list[str] = []
    marker = None
    while True:
        kwargs = {"MaxRecords": 100}
        if marker:
            kwargs["Marker"] = marker
        resp = redshift.describe_orderable_cluster_options(**kwargs)
        for opt in resp.get("OrderableClusterOptions", []):
            if opt.get("ClusterType") != cluster_type:
                continue
            nt = opt.get("NodeType")
            if nt and nt not in available:
                available.append(nt)
        marker = resp.get("Marker")
        if not marker:
            break
    chosen = next((nt for nt in _NODE_TYPE_PREFERENCE if nt in available), None)
    if chosen is None:
        if not available:
            raise AssertionError(f"no orderable {cluster_type} options in this account/region")
        chosen = sorted(available)[0]
    return chosen


def _create_available_cluster(ctx) -> dict:
    ec2 = ctx.client("ec2")
    redshift = ctx.client("redshift")

    sg_id = _open_security_group(ctx, ec2, ctx.unique_name("sim2real-rs-sg-"), 5439)
    ctx.on_cleanup(lambda: _delete_until_free(
        lambda: ec2.delete_security_group(GroupId=sg_id),
        "DependencyViolation", ("InvalidGroup.NotFound",), 600,
    ))
    subnet_group = _cluster_subnet_group(ctx, redshift)

    cluster_id = ctx.unique_name("sim2real-rs-").lower()
    redshift.create_cluster(
        ClusterIdentifier=cluster_id,
        NodeType=_node_type(redshift),
        MasterUsername="adminuser",
        MasterUserPassword="S2r" + secrets.token_hex(12),
        DBName="dev",
        ClusterType="single-node",
        PubliclyAccessible=False,
        VpcSecurityGroupIds=[sg_id],
        ClusterSubnetGroupName=subnet_group,
        Tags=[{"Key": "sim2real-behavioral", "Value": "true"}],
    )
    ctx.on_cleanup(lambda: _delete_until_free(
        lambda: redshift.delete_cluster(ClusterIdentifier=cluster_id, SkipFinalClusterSnapshot=True),
        "InvalidClusterState", ("ClusterNotFound", "ClusterNotFoundFault"), 300,
    ))
    waiter = redshift.get_waiter("cluster_available")
    waiter.wait(ClusterIdentifier=cluster_id, WaiterConfig={"Delay": 2, "MaxAttempts": 600})

    account_id = ctx.client("sts").get_caller_identity()["Account"]
    arn = f"arn:aws:redshift:{ctx.region}:{account_id}:cluster:{cluster_id}"
    desc = redshift.describe_clusters(ClusterIdentifier=cluster_id)["Clusters"][0]
    endpoint = desc["Endpoint"]
    assert endpoint.get("Address"), f"an available cluster must publish an endpoint: {desc!r}"
    return {"id": cluster_id, "arn": arn, "host": endpoint["Address"], "port": endpoint["Port"]}


def _open_security_group(ctx, ec2, name: str, port: int) -> str:
    """A security group in the shared network admitting only the in-VPC runner on TCP *port*."""
    sg_id = ec2.create_security_group(
        GroupName=name,
        Description="sim2real redshift IAM-federation connectivity",
        VpcId=ctx.network().vpc_id,
    )["GroupId"]
    ec2.authorize_security_group_ingress(GroupId=sg_id, IpPermissions=[ctx.private_ingress(port)])
    return sg_id


def _cluster_subnet_group(ctx, redshift) -> str:
    """A cluster subnet group over the shared network's private subnets, deleted once free."""
    name = ctx.unique_name("sim2real-rs-subnets-").lower()
    redshift.create_cluster_subnet_group(
        ClusterSubnetGroupName=name,
        Description="sim2real shared network",
        SubnetIds=ctx.network().private_subnet_ids,
    )
    ctx.on_cleanup(lambda: _delete_until_free(
        lambda: redshift.delete_cluster_subnet_group(ClusterSubnetGroupName=name),
        "InvalidClusterSubnetGroupStateFault", ("ClusterSubnetGroupNotFoundFault",), 900,
    ))
    return name


def _delete_until_free(delete, busy_code, gone_codes, timeout_s):
    """Teardown delete: done on a gone code; busy_code (a dependency still being released) is
    retried every 2 s to the deadline, and every other error raises."""
    from botocore.exceptions import ClientError

    deadline = time.monotonic() + timeout_s
    while True:
        try:
            delete()
            return
        except ClientError as e:
            code = e.response["Error"]["Code"]
            if code in gone_codes:
                return
            if code != busy_code or time.monotonic() >= deadline:
                raise
        time.sleep(2)


def _pg_roundtrip_driver(host, port, user, password, dbname) -> None:
    import psycopg  # noqa: F401 -- import is the capability probe

    conn = psycopg.connect(
        host=host, port=int(port), user=user, password=password,
        dbname=dbname, sslmode="require", connect_timeout=15,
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


def _pg_roundtrip_cli(host, port, user, password, dbname, *, base_env) -> None:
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
    # stderr is psql's and can itself say "Connection refused" / "password authentication failed";
    # marked, because reaching here means psql ran against the minted credentials.
    if proc.returncode != 0:
        raise AssertionError(f"{DATAPLANE_MARKER}: psql failed: {proc.stderr[-500:]}")
    if "sim2real" not in proc.stdout:
        raise AssertionError(f"{DATAPLANE_MARKER}: expected round-tripped value, got {proc.stdout!r}")


def _sql_roundtrip(host, port, user, password, *, dbname="dev", budget_s=180, base_env) -> None:
    """Round-trip preferring psycopg, then psql. Retries the CONNECT only: a freshly-available
    cluster's endpoint accepts connections a little after the control plane calls it available,
    which is warm-up, not a fidelity signal. Having spent the budget, this is the minted
    credentials failing to authenticate/execute against the target's data plane."""
    import shutil

    if _has_psycopg():
        path, run_rt = "driver:psycopg", _pg_roundtrip_driver
    elif shutil.which("psql"):
        path, run_rt = "cli:psql", functools.partial(_pg_roundtrip_cli, base_env=base_env)
    else:  # pragma: no cover - _require_sql_client already failed fast on this
        raise RequiredToolMissing(['psycopg', 'psql'])

    deadline = time.time() + budget_s
    last_exc = None
    while True:
        try:
            run_rt(host, port, user, password, dbname)
            return
        except AssertionError:
            raise
        except Exception as exc:  # noqa: BLE001 - connection warm-up, retried below
            last_exc = exc
            if time.time() >= deadline:
                raise AssertionError(
                    f"{DATAPLANE_MARKER}: IAM-federated credentials for {user!r} did not "
                    f"authenticate/execute SQL against {host}:{port} within {budget_s}s via "
                    f"{path}: {last_exc!r}"
                ) from last_exc
            time.sleep(2)


def _has_psycopg() -> bool:
    try:
        import psycopg  # noqa: F401
    except ImportError:
        return False
    return True


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
