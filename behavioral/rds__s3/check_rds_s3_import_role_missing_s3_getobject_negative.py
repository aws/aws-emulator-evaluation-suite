"""rds-s3-import-role-missing-s3-getobject-negative."""
from __future__ import annotations

import ipaddress
import secrets
import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "rds-s3-import-role-missing-s3-getobject-negative"
GROUP = "permission-boundary"
SERVICES = ["rds", "s3"]


@tags("axis:rejection", "cap:c3", "cap:c4", "cap:c7", "concern:data-plane", "concern:e2e", "concern:negative-classes", "dp:native", "net:private", "plane:data")
def run(ctx) -> None:
    """An s3Import role that trusts RDS but lacks s3:GetObject reaches ACTIVE, yet
    aws_s3.table_import_from_s3() fails with an S3 access error and writes no row; a role with
    s3:GetObject/ListBucket on the same table makes the identical import succeed."""
    import psycopg

    bucket = _create_bucket(ctx)
    key = "sim2real-import.csv"
    csv_body = "id,name\n1,alpha\n2,beta\n"
    s3 = ctx.client("s3")
    s3.put_object(Bucket=bucket, Key=key, Body=csv_body.encode("utf-8"))

    vpc_id, subnet_ids = _default_vpc_subnets(ctx)
    subnet_group = _create_subnet_group(ctx, subnet_ids)
    sg_id = _create_open_postgres_sg(ctx, vpc_id)
    cluster_id, master_password = _create_cluster(ctx, subnet_group, sg_id)
    endpoint, port = _create_instance(ctx, cluster_id)
    endpoint_dial, port_dial = ctx.endpoint_host(endpoint, int(port))

    rds = ctx.client("rds")

    # Role trusts rds.amazonaws.com and can list the bucket, but is denied
    # s3:GetObject: the one thing broken for this negative is exactly the
    # permission the check name promises, not S3 access wholesale.
    list_only_policy = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Action": ["s3:ListBucket"],
                "Resource": [f"arn:aws:s3:::{bucket}"],
            }
        ],
    }
    no_perm_role_arn = _create_role(ctx, "rds.amazonaws.com", list_only_policy)
    _add_role_with_retry(rds, cluster_id, no_perm_role_arn, "s3Import")
    status = _poll_associated_role_status(rds, cluster_id, no_perm_role_arn, "s3Import", timeout_s=300)
    assert status == "ACTIVE", f"expected trusted-but-permissionless role to reach ACTIVE, got {status}"

    conn = _connect_with_retry(psycopg, endpoint_dial, port_dial, "sim2real", master_password, timeout_s=180)
    try:
        conn.autocommit = True
        cur = conn.cursor()
        cur.execute("CREATE EXTENSION IF NOT EXISTS aws_s3 CASCADE;")
        cur.execute("CREATE TABLE neg_import (id int, name text);")

        import_failed = False
        try:
            cur.execute(
                "SELECT aws_s3.table_import_from_s3("
                "'neg_import', '', '(format csv, header true)', "
                "aws_commons.create_s3_uri(%s, %s, %s));",
                (bucket, key, ctx.region),
            )
        except psycopg.Error:
            import_failed = True
        assert import_failed, "import should have failed due to missing s3:GetObject"

        cur.execute("SELECT count(*) FROM neg_import;")
        (row_count,) = cur.fetchone()
        assert row_count == 0, f"expected no rows transferred, found {row_count}"

        # Positive control, same file, same cluster/instance: swap in a role that
        # actually has s3:GetObject/ListBucket and the identical import succeeds.
        policy = {
            "Version": "2012-10-17",
            "Statement": [
                {
                    "Effect": "Allow",
                    "Action": ["s3:GetObject", "s3:ListBucket"],
                    "Resource": [f"arn:aws:s3:::{bucket}", f"arn:aws:s3:::{bucket}/*"],
                }
            ],
        }
        good_role_arn = _create_role(ctx, "rds.amazonaws.com", policy)
        rds.remove_role_from_db_cluster(
            DBClusterIdentifier=cluster_id, RoleArn=no_perm_role_arn, FeatureName="s3Import"
        )
        _add_role_with_retry(rds, cluster_id, good_role_arn, "s3Import")
        good_status = _poll_associated_role_status(
            rds, cluster_id, good_role_arn, "s3Import", timeout_s=300
        )
        assert good_status == "ACTIVE", f"expected permissioned role to reach ACTIVE, got {good_status}"

        cur.execute("CREATE TABLE pos_import (id int, name text);")
        _run_import_with_retry(
            cur, psycopg, "pos_import", bucket, key, ctx.region, timeout_s=120
        )
        cur.execute("SELECT count(*) FROM pos_import;")
        (pos_row_count,) = cur.fetchone()
        assert pos_row_count == 2, f"expected 2 imported rows, found {pos_row_count}"
    finally:
        conn.close()


def _default_vpc_subnets(ctx):
    ec2 = ctx.client("ec2")
    vpcs = ec2.describe_vpcs(Filters=[{"Name": "vpc-id", "Values": [ctx.network().vpc_id]}])["Vpcs"]
    if not vpcs:
        raise AssertionError("no shared network VPC available to build a DB subnet group")
    vpc_id = vpcs[0]["VpcId"]
    return vpc_id, _private_s3_subnets(ctx, ec2, _cleanup_deadline())


def _create_subnet_group(ctx, subnet_ids):
    rds = ctx.client("rds")
    name = ctx.unique_name("sim2real-subnetgrp-")
    rds.create_db_subnet_group(
        DBSubnetGroupName=name,
        DBSubnetGroupDescription="sim2real behavioral check",
        SubnetIds=subnet_ids,
    )
    ctx.on_cleanup(lambda: rds.delete_db_subnet_group(DBSubnetGroupName=name))
    return name


def _create_open_postgres_sg(ctx, vpc_id):
    ec2 = ctx.client("ec2")
    name = ctx.unique_name("sim2real-pg-sg-")
    resp = ec2.create_security_group(
        GroupName=name,
        Description="sim2real behavioral check: allow inbound postgres for native round trip",
        VpcId=vpc_id,
        TagSpecifications=[
            {
                "ResourceType": "security-group",
                "Tags": [{"Key": "Name", "Value": name}],
            }
        ],
    )
    sg_id = resp["GroupId"]
    ctx.on_cleanup(lambda: ec2.delete_security_group(GroupId=sg_id))
    ec2.authorize_security_group_ingress(
        GroupId=sg_id,
        IpPermissions=[
            ctx.private_ingress(5432)
        ],
    )
    return sg_id


def _create_cluster(ctx, subnet_group, sg_id):
    rds = ctx.client("rds")
    cluster_id = ctx.unique_name("sim2real-cluster-")
    password = "S2r" + secrets.token_urlsafe(18)
    rds.create_db_cluster(
        DBClusterIdentifier=cluster_id,
        Engine="aurora-postgresql",
        MasterUsername="sim2real",
        MasterUserPassword=password,
        DBSubnetGroupName=subnet_group,
        VpcSecurityGroupIds=[sg_id],
        BackupRetentionPeriod=1,
    )
    ctx.on_cleanup(
        lambda: _delete_cluster_and_wait(rds, DBClusterIdentifier=cluster_id, SkipFinalSnapshot=True)
    )
    waiter = rds.get_waiter("db_cluster_available")
    waiter.wait(DBClusterIdentifier=cluster_id, WaiterConfig={"Delay": 2, "MaxAttempts": 600})
    return cluster_id, password


def _create_instance(ctx, cluster_id):
    rds = ctx.client("rds")
    instance_id = ctx.unique_name("sim2real-instance-")
    rds.create_db_instance(
        DBInstanceIdentifier=instance_id,
        DBClusterIdentifier=cluster_id,
        Engine="aurora-postgresql",
        DBInstanceClass="db.t4g.medium",
        PubliclyAccessible=False,
    )
    ctx.on_cleanup(
        lambda: _delete_instance_and_wait(rds, DBInstanceIdentifier=instance_id, SkipFinalSnapshot=True)
    )
    waiter = rds.get_waiter("db_instance_available")
    waiter.wait(DBInstanceIdentifier=instance_id, WaiterConfig={"Delay": 2, "MaxAttempts": 900})
    desc = rds.describe_db_instances(DBInstanceIdentifier=instance_id)["DBInstances"][0]
    endpoint = desc["Endpoint"]["Address"]
    port = desc["Endpoint"]["Port"]
    return endpoint, port


def _create_role(ctx, trust_service, inline_policy):
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-role-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": {"Service": trust_service},
                "Action": "sts:AssumeRole",
            }
        ],
    }
    resp = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust))
    arn = resp["Role"]["Arn"]
    ctx.on_cleanup(lambda: iam.delete_role(RoleName=name))
    if inline_policy is not None:
        pol_name = ctx.unique_name("sim2real-policy-")
        iam.put_role_policy(
            RoleName=name, PolicyName=pol_name, PolicyDocument=json.dumps(inline_policy)
        )
        ctx.on_cleanup(lambda: iam.delete_role_policy(RoleName=name, PolicyName=pol_name))
    return arn


def _create_bucket(ctx):
    s3 = ctx.client("s3")
    name = ctx.unique_name("sim2real-rds-s3-")
    if ctx.region and ctx.region != "us-east-1":
        s3.create_bucket(
            Bucket=name, CreateBucketConfiguration={"LocationConstraint": ctx.region}
        )
    else:
        s3.create_bucket(Bucket=name)

    def _cleanup():
        objs = s3.list_objects_v2(Bucket=name).get("Contents", [])
        if objs:
            s3.delete_objects(
                Bucket=name, Delete={"Objects": [{"Key": o["Key"]} for o in objs]}
            )
        s3.delete_bucket(Bucket=name)

    ctx.on_cleanup(_cleanup)
    return name


def _add_role_with_retry(rds, cluster_id, role_arn, feature_name, attempts=10, delay_s=6):
    last_exc = None
    for _ in range(attempts):
        try:
            rds.add_role_to_db_cluster(
                DBClusterIdentifier=cluster_id, RoleArn=role_arn, FeatureName=feature_name
            )
            return
        except ClientError as exc:
            last_exc = exc
            time.sleep(delay_s)
    raise last_exc


def _poll_associated_role_status(rds, cluster_id, role_arn, feature_name, timeout_s=300, interval_s=10):
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        desc = rds.describe_db_clusters(DBClusterIdentifier=cluster_id)["DBClusters"][0]
        for role in desc.get("AssociatedRoles", []):
            if role["RoleArn"] == role_arn and role.get("FeatureName") == feature_name:
                last = role["Status"]
                if last in ("ACTIVE", "INVALID"):
                    return last
        time.sleep(interval_s)
    return last


def _connect_with_retry(psycopg, host, port, user, password, timeout_s=180, interval_s=10):
    deadline = time.monotonic() + timeout_s
    last_exc = None
    while time.monotonic() < deadline:
        try:
            return psycopg.connect(
                host=host, port=port, user=user, password=password, dbname="postgres", connect_timeout=10,
                cursor_factory=psycopg.ClientCursor,
            )
        except psycopg.OperationalError as exc:
            last_exc = exc
            time.sleep(interval_s)
    raise last_exc


def _run_import_with_retry(cur, psycopg, table, bucket, key, region, timeout_s=120, interval_s=10):
    # The IAM role assumption for a freshly-associated feature can lag briefly even
    # after the association reports ACTIVE; poll the actual import call itself.
    deadline = time.monotonic() + timeout_s
    last_exc = None
    while time.monotonic() < deadline:
        try:
            cur.execute(
                "SELECT aws_s3.table_import_from_s3("
                "%s, '', '(format csv, header true)', "
                "aws_commons.create_s3_uri(%s, %s, %s));",
                (table, bucket, key, region),
            )
            return
        except psycopg.Error as exc:
            last_exc = exc
            time.sleep(interval_s)
    raise last_exc


def _delete_instance_and_wait(rds, **kwargs) -> None:
    """Delete a DB instance and wait until it is gone, so the teardowns after it succeed."""
    rds.delete_db_instance(**kwargs)
    rds.get_waiter("db_instance_deleted").wait(
        DBInstanceIdentifier=kwargs["DBInstanceIdentifier"], WaiterConfig={"Delay": 2, "MaxAttempts": 600}
    )


def _delete_cluster_and_wait(rds, **kwargs) -> None:
    """Delete a DB cluster and wait until it is gone, so the teardowns after it succeed."""
    rds.delete_db_cluster(**kwargs)
    rds.get_waiter("db_cluster_deleted").wait(
        DBClusterIdentifier=kwargs["DBClusterIdentifier"], WaiterConfig={"Delay": 2, "MaxAttempts": 600}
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
