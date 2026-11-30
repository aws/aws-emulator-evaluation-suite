"""rds-s3-import-feature-name-mismatch-negative."""

from __future__ import annotations

import ipaddress
import json
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "rds-s3-import-feature-name-mismatch-negative"
GROUP = "permission-boundary"
SERVICES = ["rds", "s3"]


@tags(
    "axis:rejection",
    "cap:c3",
    "cap:c4",
    "concern:data-plane",
    "concern:e2e",
    "concern:negative-classes",
    "dp:native",
    "net:private",
    "plane:data",
)
def run(ctx) -> None:
    """A correctly trusted and permissioned role associated under s3Export reaches ACTIVE yet cannot
    back aws_s3.table_import_from_s3; once the same role is re-associated under s3Import the
    import succeeds, because the feature name, not the role, gates the import."""
    import psycopg  # noqa: F401

    bucket = _create_bucket(ctx)
    key = "imports/data.csv"
    _put_csv(ctx, bucket, key, ["id,name", "1,alice", "2,bob"])
    role_arn = _create_s3_role(
        ctx,
        bucket,
        ["s3:GetObject", "s3:ListBucket", "s3:PutObject", "s3:AbortMultipartUpload"],
    )
    sg_id = _open_ingress_sg(ctx, 5432)
    conn_info = _create_postgres_instance(ctx, sg_id)

    export_role = _add_role_and_wait(ctx, conn_info["db_id"], role_arn, "s3Export")
    assert export_role["Status"] == "ACTIVE", (
        f"expected the s3Export role association to converge to ACTIVE, got {export_role['Status']}"
    )

    conn = _wait_for_pg_connect(conn_info)
    try:
        cur = conn.cursor()
        cur.execute("CREATE EXTENSION IF NOT EXISTS aws_s3 CASCADE")
        cur.execute("CREATE TABLE t_import (id integer, name text)")

        err = _pg_attempt(
            lambda: cur.execute(
                "SELECT aws_s3.table_import_from_s3(%s, %s, %s, "
                "aws_commons.create_s3_uri(%s, %s, %s))",
                ("t_import", "", "(format csv, header true)", bucket, key, ctx.region),
            )
        )
        assert err is not None, (
            "expected import to fail when the role is only associated for s3Export"
        )
        err_msg = str(err)
        assert any(
            kw in err_msg.lower()
            for kw in ("role", "iam", "s3", "permission", "credential", "feature")
        ), (
            f"expected the s3Export-only import failure to name the role/feature/permission problem, "
            f"got: {err_msg!r}"
        )
        cur.execute("SELECT count(*) FROM t_import")
        count = cur.fetchone()[0]
        assert count == 0, (
            f"expected 0 imported rows with only an s3Export association, got {count}"
        )

        # Restore: remove the s3Export association, then associate the SAME role under
        # s3Import and retry the identical import call.
        _remove_role_and_wait(ctx, conn_info["db_id"], role_arn, "s3Export")
        import_role = _add_role_and_wait(ctx, conn_info["db_id"], role_arn, "s3Import")
        assert import_role["Status"] == "ACTIVE", (
            f"expected the s3Import role association to converge to ACTIVE, got {import_role['Status']}"
        )

        # The DB instance's own credential cache for aws_s3 lags the AssociatedRoles ACTIVE
        # status reported by describe_db_instances, so retry the import within a bound rather
        # than trusting the control-plane status alone.
        _retry_import_until_credentials_ready(cur, bucket, key, ctx.region)
        cur.execute("SELECT count(*) FROM t_import")
        count_after = cur.fetchone()[0]
    finally:
        conn.close()

    assert count_after == 2, (
        f"expected 2 imported rows once the role is re-associated as s3Import, got {count_after}"
    )


def _pg_attempt(fn):
    try:
        fn()
        return None
    except Exception as e:  # noqa: BLE001 - native protocol error surface varies by version
        return e


def _retry_import_until_credentials_ready(
    cur, bucket, key, region, timeout_s=300.0, interval_s=15.0
):
    deadline = time.monotonic() + timeout_s
    last_err = None
    while time.monotonic() < deadline:
        err = _pg_attempt(
            lambda: cur.execute(
                "SELECT aws_s3.table_import_from_s3(%s, %s, %s, "
                "aws_commons.create_s3_uri(%s, %s, %s))",
                ("t_import", "", "(format csv, header true)", bucket, key, region),
            )
        )
        if err is None:
            return
        msg = str(err).lower()
        if not any(
            kw in msg
            for kw in ("credential", "s3import", "not be accessed", "not associated")
        ):
            raise AssertionError(
                f"import failed for a reason unrelated to s3Import credential-cache propagation: {err!r}"
            ) from err
        last_err = err
        time.sleep(interval_s)
    raise AssertionError(
        f"import never succeeded within {timeout_s}s of the s3Import association reaching ACTIVE "
        f"(last error: {last_err!r})"
    )


def _poll_until(probe, predicate, timeout_s=60.0, interval_s=5.0, desc="condition"):
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if predicate(last):
            return last
        time.sleep(interval_s)
    raise AssertionError(f"{desc} not met within {timeout_s}s (last={last!r})")


def _create_bucket(ctx):
    s3 = ctx.client("s3")
    name = ctx.unique_name("sim2real-rdss3-")
    kwargs = {}
    if ctx.region != "us-east-1":
        # us-east-1 is the sole region where S3 rejects an explicit LocationConstraint on
        # CreateBucket; every other region requires one naming itself.
        kwargs["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(Bucket=name, **kwargs)
    s3.put_bucket_tagging(
        Bucket=name, Tagging={"TagSet": [{"Key": "sim2real", "Value": "true"}]}
    )

    def _cleanup():
        objs = s3.list_objects_v2(Bucket=name).get("Contents", [])
        if objs:
            failed = s3.delete_objects(
                Bucket=name, Delete={"Objects": [{"Key": o["Key"]} for o in objs]}
            ).get("Errors")
            if failed:
                raise RuntimeError(f"DeleteObjects left {len(failed)} object(s): {failed[:3]}")
        s3.delete_bucket(Bucket=name)

    ctx.on_cleanup(_cleanup)
    return name


def _put_csv(ctx, bucket, key, rows):
    ctx.client("s3").put_object(
        Bucket=bucket, Key=key, Body=("\n".join(rows) + "\n").encode("utf-8")
    )


def _create_s3_role(ctx, bucket, actions, trust_service="rds.amazonaws.com"):
    iam = ctx.client("iam")
    role_name = ctx.unique_name("sim2real-rdss3-role-")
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
    role = iam.create_role(
        RoleName=role_name,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": "true"}],
    )
    role_arn = role["Role"]["Arn"]
    policy_name = f"{role_name}-policy"
    policy_doc = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Action": actions,
                "Resource": [f"arn:aws:s3:::{bucket}", f"arn:aws:s3:::{bucket}/*"],
            }
        ],
    }
    iam.put_role_policy(
        RoleName=role_name,
        PolicyName=policy_name,
        PolicyDocument=json.dumps(policy_doc),
    )

    def _cleanup():
        iam.delete_role_policy(RoleName=role_name, PolicyName=policy_name)
        iam.delete_role(RoleName=role_name)

    ctx.on_cleanup(_cleanup)
    return role_arn


def _master_password():
    return "S2r" + uuid.uuid4().hex[:16] + "!Aa"


def _open_ingress_sg(ctx, port):
    ec2 = ctx.client("ec2")
    vpcs = ec2.describe_vpcs(Filters=[{"Name": "vpc-id", "Values": [ctx.network().vpc_id]}])[
        "Vpcs"
    ]
    if not vpcs:
        raise AssertionError(
            "no shared network VPC in this account/region; cannot provision a private "
            "RDS instance for a native PostgreSQL protocol round-trip"
        )
    vpc_id = vpcs[0]["VpcId"]
    sg_id = _own_ingress_sg(ctx, ec2, vpc_id, port)
    return sg_id


def _create_postgres_instance(ctx, sg_id):
    rds = ctx.client("rds")
    db_id = ctx.unique_name("sim2real-rdss3-pg-")
    password = _master_password()
    subnet_group = _network_db_subnet_group(ctx, rds)
    rds.create_db_instance(
        DBInstanceIdentifier=db_id,
        Engine="postgres",
        DBInstanceClass="db.t3.micro",
        MasterUsername="s2radmin",
        MasterUserPassword=password,
        AllocatedStorage=20,
        PubliclyAccessible=False,
        VpcSecurityGroupIds=[sg_id],
        BackupRetentionPeriod=0,
        Tags=[{"Key": "sim2real", "Value": "true"}],
        DBSubnetGroupName=subnet_group,
    )
    ctx.on_cleanup(
        lambda: rds.delete_db_instance(
            DBInstanceIdentifier=db_id, SkipFinalSnapshot=True
        )
    )
    inst = _poll_until(
        lambda: rds.describe_db_instances(DBInstanceIdentifier=db_id)["DBInstances"][0],
        lambda i: i["DBInstanceStatus"] == "available",
        timeout_s=1200,
        interval_s=30,
        desc="db instance available",
    )
    host, port = ctx.endpoint_host(inst["Endpoint"]["Address"], int(inst["Endpoint"]["Port"]))
    return {
        "db_id": db_id,
        "host": host,
        "port": port,
        "user": "s2radmin",
        "password": password,
    }


def _wait_for_pg_connect(conn_info, timeout_s=180, interval_s=10):
    import psycopg

    deadline = time.monotonic() + timeout_s
    last_err = None
    while time.monotonic() < deadline:
        try:
            conn = psycopg.connect(
                host=conn_info["host"],
                port=conn_info["port"],
                user=conn_info["user"],
                password=conn_info["password"],
                dbname="postgres",
                connect_timeout=10,
                sslmode="require",
                cursor_factory=psycopg.ClientCursor,
            )
            conn.autocommit = True
            return conn
        except Exception as e:  # noqa: BLE001 - retry any transient connect failure
            last_err = e
            time.sleep(interval_s)
    raise AssertionError(
        f"could not connect to RDS PostgreSQL instance within {timeout_s}s: {last_err}"
    )


def _add_role_and_wait(ctx, db_id, role_arn, feature_name, timeout_s=600):
    rds = ctx.client("rds")

    def _try_add():
        try:
            rds.add_role_to_db_instance(
                DBInstanceIdentifier=db_id, RoleArn=role_arn, FeatureName=feature_name
            )
            return True
        except ClientError as e:
            if e.response["Error"]["Code"] in (
                "InvalidParameterValue",
                "InvalidParameterCombination",
            ):
                # The IAM role/policy may not have propagated to RDS yet; bounded retry, not a sleep.
                return None
            raise

    _poll_until(
        _try_add,
        lambda ok: ok is not None,
        timeout_s=60.0,
        interval_s=5.0,
        desc=f"add_role_to_db_instance accepted for FeatureName={feature_name} (IAM propagation)",
    )

    # The instance refuses role changes while another one is in flight; retry that refusal.
    ctx.on_cleanup(lambda: _retry_busy(
        lambda: rds.remove_role_from_db_instance(
            DBInstanceIdentifier=db_id, RoleArn=role_arn, FeatureName=feature_name
        ),
        ("InvalidDBInstanceState",),
        ("DBInstanceNotFound", "DBInstanceRoleNotFound"),
        _cleanup_deadline(),
    ))

    def _probe():
        roles = rds.describe_db_instances(DBInstanceIdentifier=db_id)["DBInstances"][
            0
        ].get("AssociatedRoles", [])
        for r in roles:
            if r["RoleArn"] == role_arn and r["FeatureName"] == feature_name:
                return r
        return None

    return _poll_until(
        _probe,
        lambda r: r is not None and r["Status"] in ("ACTIVE", "INVALID"),
        timeout_s=timeout_s,
        interval_s=10,
        desc="role association status",
    )


def _remove_role_and_wait(ctx, db_id, role_arn, feature_name, timeout_s=120):
    rds = ctx.client("rds")
    rds.remove_role_from_db_instance(
        DBInstanceIdentifier=db_id, RoleArn=role_arn, FeatureName=feature_name
    )

    def _probe():
        roles = rds.describe_db_instances(DBInstanceIdentifier=db_id)["DBInstances"][
            0
        ].get("AssociatedRoles", [])
        for r in roles:
            if r["RoleArn"] == role_arn and r["FeatureName"] == feature_name:
                return r
        return None

    _poll_until(
        _probe,
        lambda r: r is None,
        timeout_s=timeout_s,
        interval_s=5.0,
        desc=f"role association for FeatureName={feature_name} removed",
    )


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
        IpPermissions=[
            ctx.private_ingress(port)
        ],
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
        time.sleep(20)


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
