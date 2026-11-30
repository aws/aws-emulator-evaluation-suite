"""get-cluster-credentials-temporary-scoped-access."""
from __future__ import annotations

import datetime
import secrets
import time
from typing import Any

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-cluster-credentials-temporary-scoped-access"
GROUP = "data-plane"
SERVICES = ["redshift"]


@tags("axis:happy-path", "cap:c3", "cap:c4", "concern:data-plane", "concern:representation", "dp:native", "net:private", "plane:data")
def run(ctx) -> None:
    """GetClusterCredentials mints a distinct password per DbUser with the requested expiry;
    each logs in over the Postgres wire as its own user, and A's DbUser with B's password is
    refused.
    """
    # A missing driver must raise here, not be turned into an AssertionError: that is the
    # runner's environment, not a target defect, and an unguarded ImportError is graded
    # accordingly.
    import psycopg

    ec2 = ctx.client("ec2")
    redshift = ctx.client("redshift")
    sg_id = _open_security_group(ec2, ctx.unique_name("sim2real-rsscope-sg-"), 5439, ctx=ctx)
    ctx.on_cleanup(lambda: _delete_security_group(ec2, sg_id))

    cluster = _create_available_cluster(ctx, sg_id)
    duration_seconds = 900
    db_user_a, db_user_b = "scopedusera", "scopeduserb"

    creds_a = redshift.get_cluster_credentials(
        ClusterIdentifier=cluster["id"],
        DbUser=db_user_a,
        DbName="dev",
        AutoCreate=True,
        DurationSeconds=duration_seconds,
    )
    creds_b = redshift.get_cluster_credentials(
        ClusterIdentifier=cluster["id"],
        DbUser=db_user_b,
        DbName="dev",
        AutoCreate=True,
        DurationSeconds=duration_seconds,
    )

    # Scoped to exactly the requested DbUser (AutoCreate=True -> "IAMA:" prefix per API contract).
    assert creds_a["DbUser"] == f"IAMA:{db_user_a}", creds_a["DbUser"]
    assert creds_b["DbUser"] == f"IAMA:{db_user_b}", creds_b["DbUser"]

    # Each call mints a fresh, distinct temporary secret -- not a fixed/shared credential.
    assert creds_a["DbPassword"] and creds_b["DbPassword"], (
        f"GetClusterCredentials must return a non-empty DbPassword for both mints, got "
        f"a={creds_a['DbPassword']!r} b={creds_b['DbPassword']!r}"
    )
    assert creds_a["DbPassword"] != creds_b["DbPassword"], (
        "two independent GetClusterCredentials calls must mint two distinct passwords, got "
        "the same secret for both"
    )

    now = datetime.datetime.now(datetime.timezone.utc)
    for creds in (creds_a, creds_b):
        expires_in = (creds["Expiration"] - now).total_seconds()
        # Requested a 900s window; allow slack for request/round-trip latency but the
        # expiry must reflect the requested duration, not some other fixed value.
        assert 780.0 <= expires_in <= 920.0, f"unexpected expiry offset: {expires_in}s"

    # Login uses the returned "IAMA:" DbUser, but current_user reports the plain "IAM:" form
    # regardless of AutoCreate.
    endpoint = cluster["endpoint"]
    address, port = ctx.endpoint_host(endpoint["Address"], int(endpoint["Port"]))
    endpoint = {**endpoint, "Address": address, "Port": port}
    current_a = _current_user(ctx, endpoint, creds_a["DbUser"], creds_a["DbPassword"])
    assert current_a == f"IAM:{db_user_a}", (
        f"connecting with credential A must authenticate as the plain identity "
        f"'IAM:{db_user_a}'; the database's SQL layer instead saw {current_a!r}"
    )
    current_b = _current_user(ctx, endpoint, creds_b["DbUser"], creds_b["DbPassword"])
    assert current_b == f"IAM:{db_user_b}", (
        f"connecting with credential B must authenticate as the plain identity "
        f"'IAM:{db_user_b}'; the database's SQL layer instead saw {current_b!r}"
    )
    assert current_a != current_b, (
        "two distinct DbUser mints must authenticate as two distinct SQL-layer identities"
    )

    # Cross-wired negative: A's identity with B's password must be refused -- proves the
    # password is bound to the specific DbUser it was minted for, not honoured cluster-wide.
    try:
        rejected_conn = _pg_connect(
            ctx, endpoint["Address"], endpoint["Port"], creds_a["DbUser"], creds_b["DbPassword"],
            "dev", warm_s=0.0, timeout_s=180,
        )
        rejected_conn.close()
        raise AssertionError(
            f"authenticating as {creds_a['DbUser']!r} with credential B's password must be "
            f"rejected -- a minted password must be scoped to the DbUser it was issued for"
        )
    except psycopg.OperationalError as exc:
        # Redshift's IAM-credential path says "IAM authentication failed", not Postgres's
        # generic "password authentication failed".
        assert "IAM authentication failed" in str(exc), (
            f"expected an IAM-authentication rejection for the cross-wired login, got {exc!r}"
        )




def _deadline(ctx, timeout_s: float) -> float:
    """Monotonic deadline ``timeout_s`` ahead, capped by the run's remaining time."""
    left = ctx.time_left()
    return time.monotonic() + (timeout_s if left is None else max(1.0, min(timeout_s, left - 10.0)))


def _password() -> str:
    return "Sim2Real9" + secrets.token_hex(8)


def _code_of(exc: Exception) -> str:
    if isinstance(exc, ClientError):
        return exc.response["Error"]["Code"]
    return f"EXC:{type(exc).__name__}"


def _open_security_group(ec2, name: str, port: int, *, ctx) -> str:
    """A dedicated VPC security group admitting only the in-VPC runner on *port* -- not the shared
    default SG, so this check's network change cannot affect a concurrent run in the same account."""
    vpcs = ec2.describe_vpcs(Filters=[{"Name": "vpc-id", "Values": [ctx.network().vpc_id]}]).get("Vpcs", [])
    if not vpcs:
        raise AssertionError(f"the run's shared network {ctx.network().vpc_id} is not visible")
    sg_id = ec2.create_security_group(
        GroupName=name,
        Description="sim2real redshift scoped-access",
        VpcId=vpcs[0]["VpcId"],
        TagSpecifications=[{"ResourceType": "security-group",
                            "Tags": [{"Key": "sim2real", "Value": "rs-scoped-access"}]}],
    )["GroupId"]
    ec2.authorize_security_group_ingress(
        GroupId=sg_id,
        IpPermissions=[ctx.private_ingress(port)],
    )
    return sg_id


def _delete_security_group(ec2, sg_id: str) -> None:
    """The SG can only go once the cluster using it is gone, so retry in a bounded window."""
    deadline = time.monotonic() + 900.0
    while True:
        try:
            ec2.delete_security_group(GroupId=sg_id)
            return
        except ClientError as exc:
            if _code_of(exc) == "InvalidGroup.NotFound":
                return
            if time.monotonic() >= deadline:
                raise
        time.sleep(20)


_NODE_TYPE_PREFERENCE = ("dc2.large", "ra3.large", "ra3.xlplus")


def _node_type(redshift, cluster_type: str = "single-node") -> str:
    """Cheapest orderable node type for *cluster_type* in this region/account -- which
    node types are orderable varies by account, so a hardcoded default can be rejected
    outright with InvalidParameterValue on an account that does not carry it."""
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
        assert available, f"no orderable {cluster_type} options in this region"
        chosen = sorted(available)[0]
    return chosen


def _create_available_cluster(ctx, sg_id: str) -> dict[str, Any]:
    redshift = ctx.client("redshift")
    cluster_id = ctx.unique_name("sim2real-rs-")
    subnet_group = _network_redshift_subnet_group(ctx, redshift)
    redshift.create_cluster(
        ClusterIdentifier=cluster_id,
        NodeType=_node_type(redshift),
        ClusterType="single-node",
        MasterUsername="adminuser",
        MasterUserPassword=_password(),
        DBName="dev",
        PubliclyAccessible=False,
        VpcSecurityGroupIds=[sg_id],
        Tags=[{"Key": "sim2real", "Value": "rs-scoped-access"}],
        ClusterSubnetGroupName=subnet_group,
    )
    ctx.on_cleanup(
        lambda: redshift.delete_cluster(ClusterIdentifier=cluster_id, SkipFinalClusterSnapshot=True)
    )

    deadline = _deadline(ctx, 900.0)
    status = None
    while time.monotonic() < deadline:
        clusters = redshift.describe_clusters(ClusterIdentifier=cluster_id)["Clusters"]
        status = clusters[0]["ClusterStatus"]
        if status == "available":
            break
        time.sleep(2)
    if status != "available":
        raise AssertionError(f"cluster {cluster_id} never reached 'available' (last status={status})")

    described = redshift.describe_clusters(ClusterIdentifier=cluster_id)["Clusters"][0]
    endpoint = described["Endpoint"]
    assert endpoint.get("Address"), f"an available cluster must publish an endpoint: {described!r}"
    return {"id": cluster_id, "endpoint": endpoint}


def _pg_connect(
    ctx, host: str, port: int, user: str, password: str, dbname: str,
    warm_s: float = 180.0, timeout_s: int = 15,
):
    """Open a Postgres-wire session, retrying the connect for up to *warm_s*: a fresh cluster's
    endpoint accepts connections a little after it reports available. *warm_s=0* (one attempt) is
    for the cross-wired negative, run once two logins proved the endpoint warm."""
    deadline = _deadline(ctx, warm_s)
    while True:
        try:
            import psycopg

            conn = psycopg.connect(host=host, port=int(port), user=user, password=password,
                                    dbname=dbname, sslmode="require", connect_timeout=timeout_s,
                                    cursor_factory=psycopg.ClientCursor)
            conn.autocommit = True
            return conn
        except Exception:  # noqa: BLE001 - connection warm-up, retried until the deadline
            if warm_s <= 0 or time.monotonic() >= deadline:
                raise
            time.sleep(2)


def _current_user(ctx, endpoint: dict, db_user: str, db_password: str) -> str:
    conn = _pg_connect(ctx, endpoint["Address"], endpoint["Port"], db_user, db_password, "dev")
    try:
        cursor = conn.cursor()
        cursor.execute("SELECT current_user")
        (current,) = cursor.fetchone()
        return current
    finally:
        conn.close()


def _network_redshift_subnet_group(ctx, client) -> str:
    """A Redshift cluster subnet group over the run's shared network, deleted once nothing uses it."""
    name = ctx.unique_name("sim2real-net-rsg-")
    client.create_cluster_subnet_group(
        ClusterSubnetGroupName=name,
        Description="sim2real shared network",
        SubnetIds=ctx.network().private_subnet_ids,
        Tags=[{"Key": "sim2real:managed", "Value": "true"}],
    )
    ctx.on_cleanup(
        lambda: _delete_when_released(
            lambda: client.delete_cluster_subnet_group(ClusterSubnetGroupName=name),
            ("InvalidClusterSubnetGroupStateFault", "ClusterSubnetGroupInUse"),
            ("ClusterSubnetGroupNotFoundFault",),
        )
    )
    return name


def _delete_when_released(delete, busy_codes, gone_codes, timeout_s=1500.0, interval_s=15.0):
    """Delete a subnet group, retrying while a resource that is being deleted still uses it."""
    deadline = time.monotonic() + timeout_s
    while True:
        try:
            delete()
            return
        except ClientError as e:
            code = e.response["Error"]["Code"]
            if code in gone_codes:
                return
            if code not in busy_codes or time.monotonic() >= deadline:
                raise
        time.sleep(interval_s)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
