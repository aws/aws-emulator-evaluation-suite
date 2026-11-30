"""get-cluster-credentials-expiration-is-issuance-plus-duration-seconds."""
from __future__ import annotations

import email.utils
import secrets
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-cluster-credentials-expiration-is-issuance-plus-duration-seconds"
GROUP = "visibility-timeout-ttl"
SERVICES = ["redshift"]

#: GetClusterCredentials DurationSeconds range: 900 to 3600 seconds.
_MIN_DURATION_S = 900
#: Client/server skew and request latency on a clock-based bound.
_TOLERANCE_S = 120


def _server_time(response):
    """AWS's own clock when it produced ``response``, from the HTTP Date header."""
    raw = response.get("ResponseMetadata", {}).get("HTTPHeaders", {}).get("date")
    assert raw, "the GetClusterCredentials response carried no Date header"
    return email.utils.parsedate_to_datetime(raw)


def _refusal(fn):
    """The (code, message) of the ClientError ``fn`` raises; an unexpected success fails."""
    try:
        fn()
    except ClientError as exc:
        err = exc.response.get("Error", {})
        return err.get("Code"), err.get("Message")
    raise AssertionError("the call succeeded; expected a ClientError")


@tags("axis:rejection", "cap:c4", "concern:data-plane", "concern:negative-classes", "dp:native", "net:private", "plane:data")
def run(ctx) -> None:
    """GetClusterCredentials with the minimum DurationSeconds reports an Expiration of issuance +
    900 s (both bounds within 120 s), its password logs in over the native Postgres wire protocol,
    and a DurationSeconds below the 900-3600 s range is refused with InvalidParameterValue.

    Reference: https://docs.aws.amazon.com/redshift/latest/APIReference/API_GetClusterCredentials.html
    """
    import psycopg

    cluster = _create_private_cluster(ctx)
    redshift = ctx.client("redshift")
    creds = redshift.get_cluster_credentials(
        ClusterIdentifier=cluster["id"],
        DbUser="iamtestuser",
        DbName="dev",
        AutoCreate=True,
        DurationSeconds=_MIN_DURATION_S,
    )
    issued_at = _server_time(creds)
    lifetime_s = (creds["Expiration"] - issued_at).total_seconds()
    assert abs(lifetime_s - _MIN_DURATION_S) <= _TOLERANCE_S, (
        f"DurationSeconds={_MIN_DURATION_S} must yield an Expiration {_MIN_DURATION_S}s after "
        f"issuance (within {_TOLERANCE_S}s); got {lifetime_s:.0f}s (issued {issued_at.isoformat()}, "
        f"expires {creds['Expiration'].isoformat()})"
    )

    def _login_ok() -> bool:
        try:
            cluster_host_dial, cluster_port_dial = ctx.endpoint_host(cluster["host"], int(cluster["port"]))
            conn = psycopg.connect(
                host=cluster_host_dial,
                port=cluster_port_dial,
                dbname="dev",
                user=creds["DbUser"],
                password=creds["DbPassword"],
                sslmode="require",
                connect_timeout=10,
                cursor_factory=psycopg.ClientCursor,
            )
            conn.close()
            return True
        except psycopg.OperationalError:
            return False

    # The endpoint can take a short warm-up window to become reachable right after the cluster
    # reports "available", so the login is retried for up to 180 s.
    warmup_deadline = time.monotonic() + 180
    logged_in = False
    while True:
        if _login_ok():
            logged_in = True
            break
        if time.monotonic() >= warmup_deadline:
            break
        time.sleep(2)
    assert logged_in, "the temporary credentials were rejected for 180 s after issuance, within their validity"

    refusal = _refusal(
        lambda: redshift.get_cluster_credentials(
            ClusterIdentifier=cluster["id"],
            DbUser="iamtestuser",
            DbName="dev",
            AutoCreate=True,
            DurationSeconds=_MIN_DURATION_S - 1,
        )
    )
    expected = ("InvalidParameterValue", "Token duration must be between 900 and 3600 seconds")
    assert refusal == expected, f"DurationSeconds={_MIN_DURATION_S - 1}: expected {expected!r}, got {refusal!r}"


NODE_TYPE_PREFERENCE = ("dc2.large", "ra3.large", "ra3.xlplus")


def _node_type(rs, cluster_type="single-node") -> str:
    """Cheapest orderable node type for *cluster_type* in this region.

    Which node types are orderable varies by account and region (dc2 is withdrawn in some), so
    pinning one is a fidelity inversion — discover it the way real AWS would tell a caller.
    """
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


def _create_private_cluster(ctx) -> dict:
    """A single-node cluster in the shared network's private subnets, open only to the runner."""
    ec2 = ctx.client("ec2")
    redshift = ctx.client("redshift")

    # A security group of its own: the shared network's `default` group is never modified.
    name = ctx.unique_name("sim2real-rs-sg-")
    sg_id = ec2.create_security_group(
        GroupName=name,
        Description="sim2real redshift check",
        VpcId=ctx.network().vpc_id,
        TagSpecifications=[
            {"ResourceType": "security-group", "Tags": [{"Key": "Name", "Value": name}]}
        ],
    )["GroupId"]
    ctx.on_cleanup(lambda: _delete_sg_when_free(ec2, sg_id))
    ec2.authorize_security_group_ingress(GroupId=sg_id, IpPermissions=[ctx.private_ingress(5439)])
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
    ctx.on_cleanup(lambda: _delete_cluster(redshift, cluster_id))
    waiter = redshift.get_waiter("cluster_available")
    waiter.wait(ClusterIdentifier=cluster_id, WaiterConfig={"Delay": 2, "MaxAttempts": 900})
    desc = redshift.describe_clusters(ClusterIdentifier=cluster_id)["Clusters"][0]
    endpoint = desc["Endpoint"]
    return {"id": cluster_id, "host": endpoint["Address"], "port": endpoint["Port"]}


def _cluster_subnet_group(ctx, redshift) -> str:
    """A cluster subnet group over the shared network's private subnets, deleted once free."""
    name = ctx.unique_name("sim2real-rs-subnets-").lower()
    redshift.create_cluster_subnet_group(
        ClusterSubnetGroupName=name,
        Description="sim2real shared network",
        SubnetIds=ctx.network().private_subnet_ids,
    )
    ctx.on_cleanup(lambda: _delete_subnet_group_when_free(redshift, name))
    return name


def _delete_cluster(redshift, cluster_id):
    """Delete the cluster with no final snapshot; one already gone is done."""
    try:
        redshift.delete_cluster(ClusterIdentifier=cluster_id, SkipFinalClusterSnapshot=True)
    except ClientError as e:
        if e.response["Error"]["Code"] != "ClusterNotFound":
            raise


def _delete_subnet_group_when_free(redshift, name, timeout_s=1200.0):
    """Delete the subnet group, retrying while the deleting cluster still holds it."""
    deadline = time.monotonic() + timeout_s
    while True:
        try:
            redshift.delete_cluster_subnet_group(ClusterSubnetGroupName=name)
            return
        except ClientError as e:
            code = e.response["Error"]["Code"]
            if code == "ClusterSubnetGroupNotFoundFault":
                return
            if code != "InvalidClusterSubnetGroupStateFault" or time.monotonic() > deadline:
                raise
        time.sleep(20)


def _delete_sg_when_free(ec2, sg_id, timeout_s=1800.0):
    """Delete the group, retrying while the deleted cluster's network interfaces still hold it."""
    deadline = time.monotonic() + timeout_s
    while True:
        try:
            ec2.delete_security_group(GroupId=sg_id)
            return
        except ClientError as e:
            code = e.response["Error"]["Code"]
            if code == "InvalidGroup.NotFound":
                return
            if code != "DependencyViolation" or time.monotonic() > deadline:
                raise
        time.sleep(20)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
