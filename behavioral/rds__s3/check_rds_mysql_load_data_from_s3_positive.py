"""rds-mysql-load-data-from-s3-positive."""
from __future__ import annotations

import ipaddress
import json
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags
from fidelity_tests_runner import RequiredToolMissing

CHECK = "rds-mysql-load-data-from-s3-positive"
GROUP = "data-import"
SERVICES = ["rds", "s3"]

_POLL_INTERVAL_S = 2.0


def _budget_s(ctx, cap_s):
    """A poll's timeout: cap_s, bounded by the runner's remaining time less 5 s so the poll fails
    with its own message."""
    left = ctx.time_left()
    return cap_s if left is None else max(1.0, min(cap_s, left - 5.0))


def _budget_spent(ctx):
    """True when the runner's remaining time, not the wait's own deadline, ended a capped wait."""
    left = ctx.time_left()
    return left is not None and left <= 6.0


@tags("axis:happy-path", "cap:c3", "cap:c4", "concern:data-plane", "concern:e2e", "dp:native", "net:private", "plane:data")
def run(ctx) -> None:
    """An Aurora MySQL DB cluster with an associated s3Import IAM role can LOAD DATA FROM S3."""
    s3 = ctx.client("s3")
    rds = ctx.client("rds")

    bucket = _create_bucket(ctx)
    key = "imports/rows.csv"
    csv_body = "1,alpha\n2,beta\n3,gamma\n"
    s3.put_object(Bucket=bucket, Key=key, Body=csv_body.encode("utf-8"))

    role_arn = _create_s3_import_role(ctx, bucket, actions=["s3:GetObject", "s3:ListBucket"])
    sg_id = _create_db_security_group(ctx, 3306)
    pg_name = _create_cluster_parameter_group(ctx, role_arn)
    cluster = _create_aurora_mysql_cluster(ctx, sg_id, pg_name)
    instance_id = _create_aurora_instance(ctx, cluster["id"])
    _add_role_to_cluster(ctx, cluster["id"], role_arn)
    _reboot_instance(ctx, instance_id)
    endpoint = _cluster_endpoint(rds, cluster["id"])

    row_count = _load_once_credentials_reach_the_engine(
        ctx,
        endpoint["host"],
        endpoint["port"],
        cluster["password"],
        bucket,
        key,
    )
    assert row_count == 3, f"expected 3 rows loaded via LOAD DATA FROM S3, got {row_count}"


def _load_once_credentials_reach_the_engine(ctx, host, port, password, bucket, key, *, budget_s=300.0):
    """LOAD DATA FROM S3 once the associated role's credentials reach the engine.

    An ACTIVE association answers "Missing Credentials" for a while after the reboot; any other
    error, or that one past the budget, fails.
    """
    try:
        import pymysql  # type: ignore
    except ImportError:
        return _mysql_load_from_s3(ctx, host, port, password, bucket, key)

    deadline = time.monotonic() + _budget_s(ctx, budget_s)
    while True:
        try:
            return _mysql_load_from_s3(ctx, host, port, password, bucket, key)
        except pymysql.err.Error as exc:
            if "Missing Credentials" not in str(exc):
                raise
            if time.monotonic() >= deadline:
                if _budget_spent(ctx):
                    raise TimeoutError(
                        "LOAD DATA FROM S3 seeing the role credentials: the run budget ended first; not graded"
                    ) from exc
                raise
        time.sleep(_POLL_INTERVAL_S)


def _retry_cleanup(fn, *retry_codes, gone_codes=(), timeout_s=900.0, interval_s=20.0):
    """A teardown call, retried while AWS answers a dependency code; an already-gone resource is done."""
    from botocore.exceptions import ClientError

    deadline = time.monotonic() + timeout_s
    while True:
        try:
            return fn()
        except ClientError as exc:
            code = exc.response.get("Error", {}).get("Code")
            if code in gone_codes:
                return None
            if code not in retry_codes or time.monotonic() >= deadline:
                raise
        time.sleep(interval_s)


def _poll_until(probe, predicate, *, timeout_s=1200.0, interval_s=20.0, ctx=None):
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if predicate(last):
            return last
        time.sleep(interval_s)
    if ctx is not None and _budget_spent(ctx):
        raise TimeoutError("polled condition: the run budget ended first; not graded")
    raise AssertionError(f"condition not met within {timeout_s}s; last={last!r}")


def _empty_bucket(s3, name):
    paginator = s3.get_paginator("list_objects_v2")
    for page in paginator.paginate(Bucket=name):
        objs = [{"Key": o["Key"]} for o in page.get("Contents", [])]
        if objs:
            s3.delete_objects(Bucket=name, Delete={"Objects": objs})


def _create_bucket(ctx):
    s3 = ctx.client("s3")
    name = ctx.unique_name("sim2real-rds-import-")
    kwargs = {"Bucket": name}
    if ctx.region != "us-east-1":
        kwargs["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**kwargs)

    def _cleanup():
        _empty_bucket(s3, name)
        s3.delete_bucket(Bucket=name)

    ctx.on_cleanup(_cleanup)
    return name


def _create_s3_import_role(ctx, bucket_name, actions):
    iam = ctx.client("iam")
    role_name = ctx.unique_name("sim2real-rds-s3import-role-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "rds.amazonaws.com"}, "Action": "sts:AssumeRole"}],
    }
    role_arn = iam.create_role(RoleName=role_name, AssumeRolePolicyDocument=json.dumps(trust))["Role"]["Arn"]
    ctx.on_cleanup(lambda: iam.delete_role(RoleName=role_name))
    statement = {
        "Sid": "S3Import",
        "Effect": "Allow",
        "Action": actions,
        "Resource": [f"arn:aws:s3:::{bucket_name}", f"arn:aws:s3:::{bucket_name}/*"],
    }
    policy_name = f"{role_name}-policy"
    iam.put_role_policy(
        RoleName=role_name, PolicyName=policy_name, PolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [statement]})
    )
    ctx.on_cleanup(lambda: iam.delete_role_policy(RoleName=role_name, PolicyName=policy_name))
    return role_arn


def _create_db_security_group(ctx, port):
    ec2 = ctx.client("ec2")
    vpcs = ec2.describe_vpcs(Filters=[{"Name": "vpc-id", "Values": [ctx.network().vpc_id]}])["Vpcs"]
    if not vpcs:
        raise AssertionError("no shared network VPC in this account/region to attach an ingress rule for the native DB round-trip")
    vpc_id = vpcs[0]["VpcId"]
    name = ctx.unique_name("sim2real-rds-sg-")
    sg_id = ec2.create_security_group(
        GroupName=name,
        Description="sim2real rds behavioral test - temporary DB ingress",
        VpcId=vpc_id,
        TagSpecifications=[{"ResourceType": "security-group", "Tags": [{"Key": "Name", "Value": name}]}],
    )["GroupId"]
    ec2.authorize_security_group_ingress(
        GroupId=sg_id, IpPermissions=[ctx.private_ingress(port)]
    )
    ctx.on_cleanup(lambda: _retry_cleanup(lambda: ec2.delete_security_group(GroupId=sg_id), "DependencyViolation"))
    return sg_id


def _create_cluster_parameter_group(ctx, role_arn):
    rds = ctx.client("rds")
    pg_name = ctx.unique_name("sim2real-aurora-mysql-pg-")
    rds.create_db_cluster_parameter_group(
        DBClusterParameterGroupName=pg_name,
        DBParameterGroupFamily="aurora-mysql8.0",
        Description="sim2real behavioral test - aws_default_s3_role",
    )
    ctx.on_cleanup(lambda: _retry_cleanup(
        lambda: rds.delete_db_cluster_parameter_group(DBClusterParameterGroupName=pg_name),
        "InvalidDBParameterGroupState",
        timeout_s=1500.0,
    ))
    rds.modify_db_cluster_parameter_group(
        DBClusterParameterGroupName=pg_name,
        Parameters=[{"ParameterName": "aws_default_s3_role", "ParameterValue": role_arn, "ApplyMethod": "pending-reboot"}],
    )
    return pg_name


def _create_aurora_mysql_cluster(ctx, sg_id, pg_name):
    rds = ctx.client("rds")
    cluster_id = ctx.unique_name("sim2real-aurora-mysql-")
    password = f"Sim2Real{uuid.uuid4().hex[:12]}!"
    subnet_group = _network_db_subnet_group(ctx, rds)
    rds.create_db_cluster(
        DBClusterIdentifier=cluster_id,
        Engine="aurora-mysql",
        MasterUsername="sim2real",
        MasterUserPassword=password,
        DBClusterParameterGroupName=pg_name,
        VpcSecurityGroupIds=[sg_id],
        BackupRetentionPeriod=1,
        Tags=[{"Key": "sim2real", "Value": "rds-s3-behavioral"}],
        DBSubnetGroupName=subnet_group,
    )
    ctx.on_cleanup(lambda: rds.delete_db_cluster(DBClusterIdentifier=cluster_id, SkipFinalSnapshot=True))
    return {"id": cluster_id, "password": password}


def _create_aurora_instance(ctx, cluster_id):
    rds = ctx.client("rds")
    instance_id = ctx.unique_name("sim2real-aurora-inst-")
    rds.create_db_instance(
        DBInstanceIdentifier=instance_id,
        Engine="aurora-mysql",
        DBInstanceClass="db.t3.medium",
        DBClusterIdentifier=cluster_id,
        PubliclyAccessible=False,
        Tags=[{"Key": "sim2real", "Value": "rds-s3-behavioral"}],
    )
    ctx.on_cleanup(lambda: rds.delete_db_instance(DBInstanceIdentifier=instance_id, SkipFinalSnapshot=True))
    _poll_until(
        lambda: rds.describe_db_instances(DBInstanceIdentifier=instance_id)["DBInstances"][0],
        lambda i: i["DBInstanceStatus"] == "available",
        timeout_s=_budget_s(ctx, 1200),
        interval_s=_POLL_INTERVAL_S,
        ctx=ctx,
    )
    return instance_id


def _add_role_to_cluster(ctx, cluster_id, role_arn, *, timeout_s=180.0):
    """AddRoleToDBCluster can fail transiently while the freshly-created IAM role/policy has not
    yet propagated to be assumable by rds.amazonaws.com; bounded retry instead of a bare sleep."""
    rds = ctx.client("rds")
    deadline = time.monotonic() + _budget_s(ctx, timeout_s)
    last_exc = None
    while time.monotonic() < deadline:
        try:
            rds.add_role_to_db_cluster(DBClusterIdentifier=cluster_id, RoleArn=role_arn)
            break
        except Exception as exc:  # noqa: BLE001 - IAM role/policy propagation lag, retry until the budget runs out
            last_exc = exc
            time.sleep(_POLL_INTERVAL_S)
    else:
        if _budget_spent(ctx):
            raise TimeoutError(f"AddRoleToDBCluster on {cluster_id} accepted: the run budget ended first; not graded") from last_exc
        raise AssertionError(f"AddRoleToDBCluster did not succeed within {timeout_s}s (IAM propagation?): {last_exc!r}")
    ctx.on_cleanup(lambda: rds.remove_role_from_db_cluster(DBClusterIdentifier=cluster_id, RoleArn=role_arn))
    _poll_until(
        lambda: rds.describe_db_clusters(DBClusterIdentifier=cluster_id)["DBClusters"][0],
        lambda c: any(r["RoleArn"] == role_arn and r["Status"] == "ACTIVE" for r in c.get("AssociatedRoles", [])),
        timeout_s=_budget_s(ctx, 300),
        interval_s=_POLL_INTERVAL_S,
        ctx=ctx,
    )


def _reboot_instance(ctx, instance_id):
    """RebootDBCluster is rejected outright for aurora-mysql ("Rebooting cluster isn't supported
    for DB engine aurora-mysql"); the pending cluster-parameter-group change is picked up by
    rebooting the member instance instead."""
    rds = ctx.client("rds")
    rds.reboot_db_instance(DBInstanceIdentifier=instance_id)
    _poll_until(
        lambda: rds.describe_db_instances(DBInstanceIdentifier=instance_id)["DBInstances"][0],
        lambda i: i["DBInstanceStatus"] == "available",
        timeout_s=_budget_s(ctx, 600),
        interval_s=_POLL_INTERVAL_S,
        ctx=ctx,
    )


def _cluster_endpoint(rds, cluster_id):
    cluster = rds.describe_db_clusters(DBClusterIdentifier=cluster_id)["DBClusters"][0]
    return {"host": cluster["Endpoint"], "port": cluster["Port"]}


def _mysql_load_from_s3(ctx, host, port, password, bucket, key):
    try:
        import pymysql  # type: ignore
    except ImportError:
        pymysql = None
    s3_uri = f"s3://{bucket}/{key}"
    host_dial, port_dial = ctx.endpoint_host(host, int(port))
    if pymysql is not None:
        conn = pymysql.connect(host=host_dial, port=port_dial, user="sim2real", password=password, connect_timeout=30)
        try:
            with conn.cursor() as cur:
                cur.execute("CREATE DATABASE IF NOT EXISTS sim2real")
                cur.execute("USE sim2real")
                cur.execute("CREATE TABLE IF NOT EXISTS t1 (id INT, val VARCHAR(64))")
                cur.execute(
                    f"LOAD DATA FROM S3 '{s3_uri}' INTO TABLE t1 "
                    "FIELDS TERMINATED BY ',' LINES TERMINATED BY '\\n' (id, val)"
                )
                conn.commit()
                cur.execute("SELECT COUNT(*) FROM t1")
                return cur.fetchone()[0]
        finally:
            conn.close()
    import shutil
    import subprocess

    mysql_bin = shutil.which("mysql")
    if mysql_bin is None:
        raise RequiredToolMissing(['pymysql', 'mysql'])
    sql = (
        "CREATE DATABASE IF NOT EXISTS sim2real; USE sim2real; "
        "CREATE TABLE t1 (id INT, val VARCHAR(64)); "
        f"LOAD DATA FROM S3 '{s3_uri}' INTO TABLE t1 FIELDS TERMINATED BY ',' LINES TERMINATED BY '\\n' (id, val); "
        "SELECT COUNT(*) FROM t1;"
    )
    result = subprocess.run(
        [mysql_bin, "-h", host_dial, "-P", str(port_dial), "-u", "sim2real", f"-p{password}", "-N", "-B"],
        input=sql,
        text=True,
        check=True,
        capture_output=True,
        env=ctx.subprocess_env(),
        timeout=60,
    )
    return int(result.stdout.strip().splitlines()[-1])


def _network_db_subnet_group(ctx, client) -> str:
    """A DB subnet group over the check's own private S3-routed subnets, deleted once nothing uses it."""
    subnet_ids = _private_s3_subnets(ctx, ctx.client("ec2"), _cleanup_deadline())
    name = ctx.unique_name("sim2real-net-dbsg-")
    client.create_db_subnet_group(
        DBSubnetGroupName=name,
        DBSubnetGroupDescription="sim2real shared network",
        SubnetIds=subnet_ids,
        Tags=[{"Key": "sim2real:managed", "Value": "true"}],
    )
    ctx.on_cleanup(
        lambda: _delete_when_released(
            lambda: client.delete_db_subnet_group(DBSubnetGroupName=name),
            ("InvalidDBSubnetGroupStateFault", "InvalidDBSubnetGroupState"),
            ("DBSubnetGroupNotFoundFault",),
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


# The suite's cleanup budget; the teardowns that take _cleanup_deadline() share its one deadline.
_CLEANUP_S = 1800.0


def _cleanup_deadline():
    """The shared cleanup deadline, started by the first teardown that asks for it."""
    start: list[float] = []

    def deadline() -> float:
        if not start:
            start.append(time.monotonic() + _CLEANUP_S)
        return start[0]

    return deadline


def _retry_busy(call, busy, gone, deadline) -> None:
    """Run a delete, retrying its *busy* refusals every 2 s to the shared deadline; a *gone* code
    means already deleted, any other error raises."""
    while True:
        try:
            call()
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code in gone:
                return
            if code not in busy or time.monotonic() >= deadline():
                raise
        time.sleep(2)


def _private_s3_subnets(ctx, ec2, deadline) -> list[str]:
    """Two private subnets of this check's own in the shared VPC, on a route table of its own whose
    only way out is an S3 gateway endpoint: the DB engine reads S3 through it, and the in-VPC runner
    reaches the DB over the VPC's local route. The shared network's tables are never changed."""
    net = ctx.network()
    zones = sorted(
        z["ZoneName"]
        for z in ec2.describe_availability_zones(
            Filters=[{"Name": "state", "Values": ["available"]}]
        )["AvailabilityZones"]
        if z.get("ZoneType", "availability-zone") == "availability-zone"
    )[:2]
    if len(zones) < 2:
        raise RuntimeError(f"a DB subnet group needs two availability zones; found {zones!r}")
    tier: dict = {"endpoint": None, "associations": [], "subnets": []}
    tier["route_table"] = ec2.create_route_table(
        VpcId=net.vpc_id,
        TagSpecifications=[{"ResourceType": "route-table", "Tags": [
            {"Key": "Name", "Value": ctx.unique_name("sim2real-rds-s3-rtb-")},
            {"Key": "sim2real:managed", "Value": "true"}]}],
    )["RouteTable"]["RouteTableId"]
    ctx.on_cleanup(lambda: _delete_private_tier(ec2, tier, deadline))
    # The top eighth of the VPC lies above the shared network's public and private tiers.
    blocks = list(ipaddress.ip_network(net.cidr).subnets(new_prefix=26))
    free = blocks[len(blocks) * 7 // 8:]
    for az in zones:
        subnet = _create_free_subnet(ctx, ec2, net.vpc_id, az, free)
        tier["subnets"].append(subnet)
        tier["associations"].append(ec2.associate_route_table(
            SubnetId=subnet, RouteTableId=tier["route_table"])["AssociationId"])
    tier["endpoint"] = ec2.create_vpc_endpoint(
        VpcEndpointType="Gateway",
        VpcId=net.vpc_id,
        ServiceName=f"com.amazonaws.{ctx.region}.s3",
        RouteTableIds=[tier["route_table"]],
        TagSpecifications=[{"ResourceType": "vpc-endpoint", "Tags": [
            {"Key": "Name", "Value": ctx.unique_name("sim2real-rds-s3-vpce-")},
            {"Key": "sim2real:managed", "Value": "true"}]}],
    )["VpcEndpoint"]["VpcEndpointId"]
    return list(tier["subnets"])


def _create_free_subnet(ctx, ec2, vpc_id: str, az: str, blocks: list) -> str:
    """A subnet in the first of *blocks* no other subnet holds; a block found taken is dropped."""
    while blocks:
        cidr = str(blocks.pop(0))
        try:
            return ec2.create_subnet(
                VpcId=vpc_id, CidrBlock=cidr, AvailabilityZone=az,
                TagSpecifications=[{"ResourceType": "subnet", "Tags": [
                    {"Key": "Name", "Value": ctx.unique_name("sim2real-rds-s3-subnet-")},
                    {"Key": "sim2real:managed", "Value": "true"}]}],
            )["Subnet"]["SubnetId"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidSubnet.Conflict":
                raise
    raise RuntimeError(f"no free /26 left in {vpc_id} for a private subnet")


def _delete_private_tier(ec2, tier: dict, deadline) -> None:
    """Delete the S3 endpoint, then the route table, then the subnets, in that order."""
    if tier["endpoint"]:
        _retry_busy(lambda: _delete_endpoint(ec2, tier["endpoint"]), (),
                    ("InvalidVpcEndpointId.NotFound", "InvalidVpcEndpoint.NotFound"), deadline)
    for association in tier["associations"]:
        _retry_busy(lambda a=association: ec2.disassociate_route_table(AssociationId=a), (),
                    ("InvalidAssociationID.NotFound",), deadline)
    _retry_busy(lambda: ec2.delete_route_table(RouteTableId=tier["route_table"]),
                ("DependencyViolation",), ("InvalidRouteTableID.NotFound",), deadline)
    for subnet in tier["subnets"]:
        _retry_busy(lambda s=subnet: ec2.delete_subnet(SubnetId=s),
                    ("DependencyViolation",), ("InvalidSubnetID.NotFound",), deadline)


def _delete_endpoint(ec2, endpoint_id: str) -> None:
    """DeleteVpcEndpoints reports a refusal in Unsuccessful; raise it as the error it names."""
    failed = ec2.delete_vpc_endpoints(VpcEndpointIds=[endpoint_id]).get("Unsuccessful") or []
    if failed:
        raise ClientError({"Error": failed[0].get("Error") or {}}, "DeleteVpcEndpoints")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
