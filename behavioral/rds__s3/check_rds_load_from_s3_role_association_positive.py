"""rds-load-from-s3-role-association-positive."""

from __future__ import annotations

import ipaddress
import json
import secrets
import time
from typing import Any

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "rds-load-from-s3-role-association-positive"
GROUP = "import-delivery"
SERVICES = ["rds", "s3"]


@tags(
    "axis:happy-path",
    "cap:c3",
    "cap:c4",
    "concern:data-plane",
    "concern:e2e",
    "dp:api",
    "dp:native",
    "net:private",
    "plane:data",
)
def run(ctx) -> None:
    """An Aurora MySQL cluster with an associated s3Import IAM role can run a real
    `LOAD DATA FROM S3` statement and reads back the exact object content from S3."""
    import pymysql  # noqa: F401

    bucket = _create_bucket(ctx)
    csv_key = "import-data/rows.csv"
    csv_body = "1,alice\n2,bob\n3,carol\n"
    ctx.client("s3").put_object(Bucket=bucket, Key=csv_key, Body=csv_body.encode())

    role_arn = _create_import_role(ctx, bucket)
    vpc_id, subnet_ids, sg_id = _open_default_vpc_mysql_ingress(ctx)
    subnet_group = _create_subnet_group(ctx, subnet_ids)
    param_group = _create_cluster_param_group(ctx, role_arn)
    cluster_id, endpoint, port = _create_aurora_cluster(
        ctx, subnet_group, sg_id, param_group
    )
    _associate_s3_import_role(ctx, cluster_id, role_arn)

    master_user, master_password = _CLUSTER_CREDS[cluster_id]
    rows = _load_from_s3_and_read_back(
        ctx, endpoint, port, master_user, master_password, bucket, csv_key
    )
    assert rows == [(1, "alice"), (2, "bob"), (3, "carol")], (
        f"unexpected rows loaded: {rows}"
    )


_CLUSTER_CREDS: dict[str, tuple[str, str]] = {}


def _budget_s(ctx, cap_s):
    """A poll's timeout: cap_s, bounded by the runner's remaining time less 5 s so the poll fails
    with its own message."""
    left = ctx.time_left()
    return cap_s if left is None else max(1.0, min(cap_s, left - 5.0))


def _budget_spent(ctx):
    """True when the runner's remaining time, not the wait's own deadline, ended a capped wait."""
    left = ctx.time_left()
    return left is not None and left <= 6.0


def _wait_for(probe, predicate, timeout_s, interval_s, desc, ctx=None):
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if predicate(last):
            return last
        time.sleep(interval_s)
    if ctx is not None and _budget_spent(ctx):
        raise TimeoutError(f"{desc}: the run budget ended first; not graded")
    raise AssertionError(f"timed out waiting for {desc}; last-seen={last!r}")


def _gen_password() -> str:
    return "Aa1!" + secrets.token_urlsafe(12)


def _create_bucket(ctx) -> str:
    s3 = ctx.client("s3")
    name = ctx.unique_name("sim2real-aur-s3-").lower().replace("_", "-")
    kwargs: dict[str, Any] = {"Bucket": name}
    if ctx.region != "us-east-1":
        kwargs["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**kwargs)
    ctx.on_cleanup(lambda: _empty_and_delete_bucket(ctx, name))
    return name


def _empty_and_delete_bucket(ctx, bucket):
    s3 = ctx.client("s3")
    paginator = s3.get_paginator("list_objects_v2")
    for page in paginator.paginate(Bucket=bucket):
        objs = [{"Key": o["Key"]} for o in page.get("Contents", [])]
        if objs:
            failed = s3.delete_objects(Bucket=bucket, Delete={"Objects": objs}).get("Errors")
            if failed:
                raise RuntimeError(f"DeleteObjects left {len(failed)} object(s): {failed[:3]}")
    s3.delete_bucket(Bucket=bucket)


def _create_import_role(ctx, bucket_name) -> str:
    iam = ctx.client("iam")
    role_name = ctx.unique_name("sim2real-aur-import-role-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": {"Service": "rds.amazonaws.com"},
                "Action": "sts:AssumeRole",
            }
        ],
    }
    role = iam.create_role(
        RoleName=role_name, AssumeRolePolicyDocument=json.dumps(trust)
    )
    role_arn = role["Role"]["Arn"]
    ctx.on_cleanup(lambda: _delete_role(ctx, role_name))
    policy_doc = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Action": ["s3:GetObject", "s3:ListBucket"],
                "Resource": [
                    f"arn:aws:s3:::{bucket_name}",
                    f"arn:aws:s3:::{bucket_name}/*",
                ],
            }
        ],
    }
    iam.put_role_policy(
        RoleName=role_name,
        PolicyName="s3-import-access",
        PolicyDocument=json.dumps(policy_doc),
    )
    return role_arn


def _delete_role(ctx, role_name):
    iam = ctx.client("iam")
    try:
        for pol in iam.list_role_policies(RoleName=role_name).get("PolicyNames", []):
            iam.delete_role_policy(RoleName=role_name, PolicyName=pol)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchEntity":
            raise
    iam.delete_role(RoleName=role_name)


def _open_default_vpc_mysql_ingress(ctx):
    ec2 = ctx.client("ec2")
    vpcs = ec2.describe_vpcs(Filters=[{"Name": "vpc-id", "Values": [ctx.network().vpc_id]}])[
        "Vpcs"
    ]
    if not vpcs:
        raise AssertionError(
            "no shared network VPC found in this account/region; a native LOAD DATA FROM S3 "
            "round-trip needs a private Aurora instance, which this test "
            "provisions only via the run's shared network"
        )
    vpc_id = vpcs[0]["VpcId"]
    subnet_ids = _private_s3_subnets(ctx, ec2, _cleanup_deadline())
    sg_id = _own_ingress_sg(ctx, ec2, vpc_id, 3306)
    return vpc_id, subnet_ids, sg_id


def _create_subnet_group(ctx, subnet_ids) -> str:
    rds = ctx.client("rds")
    name = ctx.unique_name("sim2real-aur-subnetgrp-")
    rds.create_db_subnet_group(
        DBSubnetGroupName=name,
        DBSubnetGroupDescription="sim2real aurora s3-import test",
        SubnetIds=subnet_ids,
    )
    ctx.on_cleanup(lambda: rds.delete_db_subnet_group(DBSubnetGroupName=name))
    return name


def _create_cluster_param_group(ctx, role_arn) -> str:
    rds = ctx.client("rds")
    versions = rds.describe_db_engine_versions(Engine="aurora-mysql", DefaultOnly=True)[
        "DBEngineVersions"
    ]
    family = versions[0]["DBParameterGroupFamily"]
    name = ctx.unique_name("sim2real-aur-pg-")
    rds.create_db_cluster_parameter_group(
        DBClusterParameterGroupName=name,
        DBParameterGroupFamily=family,
        Description="sim2real aurora s3-import test",
    )
    ctx.on_cleanup(
        lambda: rds.delete_db_cluster_parameter_group(DBClusterParameterGroupName=name)
    )
    rds.modify_db_cluster_parameter_group(
        DBClusterParameterGroupName=name,
        Parameters=[
            {
                "ParameterName": "aws_default_s3_role",
                "ParameterValue": role_arn,
                "ApplyMethod": "pending-reboot",
            },
        ],
    )
    return name


def _create_aurora_cluster(ctx, subnet_group, sg_id, param_group):
    rds = ctx.client("rds")
    cluster_id = ctx.unique_name("sim2real-aur-cluster-")
    instance_id = ctx.unique_name("sim2real-aur-inst-")
    master_user = "admin"
    master_password = _gen_password()

    engine_version = rds.describe_db_engine_versions(
        Engine="aurora-mysql", DefaultOnly=True
    )["DBEngineVersions"][0]["EngineVersion"]

    rds.create_db_cluster(
        DBClusterIdentifier=cluster_id,
        Engine="aurora-mysql",
        EngineVersion=engine_version,
        MasterUsername=master_user,
        MasterUserPassword=master_password,
        DBSubnetGroupName=subnet_group,
        VpcSecurityGroupIds=[sg_id],
        DBClusterParameterGroupName=param_group,
        BackupRetentionPeriod=1,
        Tags=[{"Key": "sim2real", "Value": "rds-s3-behavioral"}],
    )
    ctx.on_cleanup(lambda: _delete_cluster_and_wait(rds, cluster_id))

    rds.create_db_instance(
        DBInstanceIdentifier=instance_id,
        DBClusterIdentifier=cluster_id,
        Engine="aurora-mysql",
        DBInstanceClass="db.t3.medium",
        PubliclyAccessible=False,
        Tags=[{"Key": "sim2real", "Value": "rds-s3-behavioral"}],
    )
    ctx.on_cleanup(lambda: _delete_instance_and_wait(rds, instance_id))

    _wait_for(
        lambda: rds.describe_db_instances(DBInstanceIdentifier=instance_id)[
            "DBInstances"
        ][0],
        lambda inst: inst["DBInstanceStatus"] == "available",
        timeout_s=_budget_s(ctx, 1800),
        interval_s=2,
        desc=f"aurora instance {instance_id} available",
        ctx=ctx,
    )
    cluster = rds.describe_db_clusters(DBClusterIdentifier=cluster_id)["DBClusters"][0]
    endpoint = cluster["Endpoint"]
    port = cluster["Port"]
    _CLUSTER_CREDS[cluster_id] = (master_user, master_password)
    return cluster_id, endpoint, port


def _associate_s3_import_role(ctx, cluster_id, role_arn):
    rds = ctx.client("rds")
    # Aurora MySQL rejects AddRoleToDBCluster's FeatureName="s3Import" with InvalidParameterValue
    # ("The feature name s3Import is not valid for the engine Aurora MySQL") -- confirmed on real
    # AWS. The cluster-level API takes no FeatureName for this engine; the role's purpose is
    # instead selected entirely by which cluster parameter (aws_default_s3_role) references it.
    rds.add_role_to_db_cluster(DBClusterIdentifier=cluster_id, RoleArn=role_arn)
    ctx.on_cleanup(
        lambda: rds.remove_role_from_db_cluster(
            DBClusterIdentifier=cluster_id, RoleArn=role_arn
        )
    )
    _wait_for(
        lambda: rds.describe_db_clusters(DBClusterIdentifier=cluster_id)["DBClusters"][
            0
        ],
        lambda c: any(
            r["RoleArn"] == role_arn and r["Status"] == "ACTIVE"
            for r in c.get("AssociatedRoles", [])
        ),
        timeout_s=_budget_s(ctx, 180),
        interval_s=1,
        desc=f"s3 import role association ACTIVE on {cluster_id}",
        ctx=ctx,
    )
    # aws_default_s3_role was set as pending-reboot; apply it.
    rds.reboot_db_instance(DBInstanceIdentifier=_instance_id_of(ctx, cluster_id))
    _wait_for(
        lambda: rds.describe_db_instances(
            DBInstanceIdentifier=_instance_id_of(ctx, cluster_id)
        )["DBInstances"][0],
        lambda inst: inst["DBInstanceStatus"] == "available",
        timeout_s=_budget_s(ctx, 900),
        interval_s=2,
        desc="aurora instance available after reboot",
        ctx=ctx,
    )
    # The reboot has applied aws_default_s3_role once the member's parameter group is in-sync.
    _wait_for(
        lambda: rds.describe_db_clusters(DBClusterIdentifier=cluster_id)["DBClusters"][0][
            "DBClusterMembers"
        ],
        lambda members: all(
            m.get("DBClusterParameterGroupStatus") == "in-sync" for m in members
        ),
        timeout_s=_budget_s(ctx, 900),
        interval_s=2,
        desc=f"cluster parameter group in-sync on {cluster_id} after reboot",
        ctx=ctx,
    )


def _instance_id_of(ctx, cluster_id) -> str:
    rds = ctx.client("rds")
    cluster = rds.describe_db_clusters(DBClusterIdentifier=cluster_id)["DBClusters"][0]
    return cluster["DBClusterMembers"][0]["DBInstanceIdentifier"]


def _load_from_s3_and_read_back(ctx, endpoint, port, user, password, bucket, csv_key):
    import pymysql

    deadline = time.monotonic() + _budget_s(ctx, 300)
    conn = None
    last_err = None
    while time.monotonic() < deadline:
        try:
            endpoint_dial, port_dial = ctx.endpoint_host(endpoint, int(port))
            conn = pymysql.connect(
                host=endpoint_dial,
                port=port_dial,
                user=user,
                password=password,
                connect_timeout=10,
            )
            break
        except Exception as err:  # noqa: BLE001
            last_err = err
            time.sleep(1)
    if conn is None:
        if _budget_spent(ctx):
            raise TimeoutError(f"MySQL connection to {endpoint}:{port}: the run budget ended first; not graded")
        raise AssertionError(
            f"could not open a MySQL connection to {endpoint}:{port}: {last_err}"
        )

    try:
        with conn.cursor() as cur:
            cur.execute("CREATE DATABASE IF NOT EXISTS sim2real_import")
            cur.execute(
                "CREATE TABLE sim2real_import.rows_tbl (id INT PRIMARY KEY, name VARCHAR(64))"
            )
            conn.commit()
            s3_uri = f"s3://{bucket}/{csv_key}"
            # The instance reads available a few seconds before its S3 client holds the
            # associated role's credentials; retry exactly that refusal until a capped deadline.
            load_deadline = time.monotonic() + _budget_s(ctx, 180)
            while True:
                try:
                    cur.execute(
                        f"LOAD DATA FROM S3 '{s3_uri}' INTO TABLE sim2real_import.rows_tbl "
                        "FIELDS TERMINATED BY ',' LINES TERMINATED BY '\\n' (id, name)"
                    )
                    break
                except pymysql.err.InternalError as err:
                    if "Missing Credentials" not in str(err):
                        raise
                    if time.monotonic() >= load_deadline:
                        if _budget_spent(ctx):
                            raise TimeoutError(
                                "LOAD DATA FROM S3 seeing the role credentials: the run budget ended first; not graded"
                            ) from err
                        raise
                    time.sleep(2)
            conn.commit()
            cur.execute("SELECT id, name FROM sim2real_import.rows_tbl ORDER BY id")
            return list(cur.fetchall())
    finally:
        conn.close()


def _own_ingress_sg(ctx, ec2, vpc_id, port):
    """A security group of this check's own in the default VPC, open on ``port``; the baseline's
    ``default`` group is never changed."""
    name = ctx.unique_name("sim2real-rds-s3-sg-")
    sg_id = ec2.create_security_group(
        GroupName=name,
        Description="sim2real rds s3 check",
        VpcId=vpc_id,
        TagSpecifications=[
            {"ResourceType": "security-group", "Tags": [{"Key": "Name", "Value": name}]}
        ],
    )["GroupId"]
    ctx.on_cleanup(lambda: _delete_sg_when_free(ec2, sg_id))
    ec2.authorize_security_group_ingress(
        GroupId=sg_id,
        IpPermissions=[ctx.private_ingress(port)],
    )
    return sg_id


def _delete_sg_when_free(ec2, sg_id, timeout_s=1800.0):
    """Delete the group, retrying while a deleted DB's network interfaces still hold it."""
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
        time.sleep(2)


def _delete_instance_and_wait(rds, instance_id):
    """Delete the instance and wait until it is gone, so the cluster and groups can follow."""
    rds.delete_db_instance(DBInstanceIdentifier=instance_id, SkipFinalSnapshot=True)
    rds.get_waiter("db_instance_deleted").wait(
        DBInstanceIdentifier=instance_id, WaiterConfig={"Delay": 2, "MaxAttempts": 900}
    )


def _delete_cluster_and_wait(rds, cluster_id):
    """Delete the cluster and wait until it is gone, so its parameter and subnet groups can follow."""
    rds.delete_db_cluster(DBClusterIdentifier=cluster_id, SkipFinalSnapshot=True)
    rds.get_waiter("db_cluster_deleted").wait(
        DBClusterIdentifier=cluster_id, WaiterConfig={"Delay": 2, "MaxAttempts": 900}
    )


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
