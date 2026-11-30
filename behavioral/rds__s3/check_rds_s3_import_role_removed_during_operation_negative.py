"""rds-s3-import-role-removed-during-operation-negative."""
from __future__ import annotations

import ipaddress
import json
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "rds-s3-import-role-removed-during-operation-negative"
GROUP = "permission-boundary"
SERVICES = ["rds", "s3"]

_MANAGED_TAGS = [
    {"Key": "sim2real:managed", "Value": "true"},
    {"Key": "sim2real:prefix", "Value": "sim2real-behav"},
]


@tags("axis:rejection", "cap:c2", "cap:c4", "concern:data-plane", "concern:e2e", "concern:negative-classes",
      "dp:native", "net:private", "plane:data")
def run(ctx) -> None:
    """After RemoveRoleFromDBInstance drops the s3Import role, aws_s3.table_import_from_s3 fails with the
    credentials/s3Import error and leaves its table empty while the table imported before keeps its 2 rows;
    re-associating the role makes the identical import load 2 rows."""
    import psycopg  # noqa: F401

    deadline = _cleanup_deadline()
    bucket = _create_bucket(ctx)
    key = "imports/data.csv"
    _put_csv(ctx, bucket, key, ["id,name", "1,alice", "2,bob"])
    role_arn = _create_s3_role(ctx, bucket, ["s3:GetObject", "s3:ListBucket"])
    sg_id = _open_ingress_sg(ctx, 5432, deadline)
    conn_info = _create_postgres_instance(ctx, sg_id, deadline)
    _add_role_and_wait(ctx, conn_info["db_id"], role_arn, "s3Import", deadline)

    conn = _wait_for_pg_connect(conn_info)
    try:
        cur = conn.cursor()
        cur.execute("CREATE EXTENSION IF NOT EXISTS aws_s3 CASCADE")
        cur.execute("CREATE TABLE t_before (id integer, name text)")
        cur.execute("CREATE TABLE t_after (id integer, name text)")

        # Baseline: import succeeds while the role is associated. The credentials become usable
        # inside Postgres tens of seconds after DescribeDBInstances reports the association ACTIVE
        # (until then the import raises "credentials stored with the database instance can't be
        # accessed"), so that specific, bounded transient is retried.
        _import_ready(cur, "t_before", bucket, key, ctx.region)
        cur.execute("SELECT count(*) FROM t_before")
        before_count = cur.fetchone()[0]
        assert before_count == 2, f"expected baseline import of 2 rows, got {before_count}"

        # Break the one thing under test: remove the role association.
        _remove_role_and_wait(ctx, conn_info["db_id"], role_arn, "s3Import")

        err = _import_blocked(cur, "t_after", bucket, key, ctx.region)
        assert "s3import" in str(err).lower() and "credentials" in str(err).lower(), (
            f"expected the specific 'credentials ... s3Import' rejection, got: {err}"
        )

        cur.execute("SELECT count(*) FROM t_after")
        after_count = cur.fetchone()[0]
        assert after_count == 0, f"expected 0 rows in the post-removal table, got {after_count}"

        cur.execute("SELECT count(*) FROM t_before")
        before_count_unaffected = cur.fetchone()[0]
        assert before_count_unaffected == 2, "prior successfully-imported data must be unaffected"

        # Positive control: re-associate the role and retry the identical import.
        _add_role_and_wait(ctx, conn_info["db_id"], role_arn, "s3Import", deadline)
        _import_ready(cur, "t_after", bucket, key, ctx.region)
        cur.execute("SELECT count(*) FROM t_after")
        after_count_fixed = cur.fetchone()[0]
    finally:
        conn.close()

    assert after_count_fixed == 2, f"expected 2 rows after re-associating the role, got {after_count_fixed}"


def _import_blocked(cur, table, bucket, key, region, timeout_s=300.0, interval_s=15.0):
    """Retry the import until it fails, or raise once the deadline passes with no failure.

    RemoveRoleFromDBInstance leaving AssociatedRoles (control plane) does not mean the data
    plane's cached credentials for the removed role expire in the same instant -- this is the
    same class of lag `_import_ready` retries around on the opposite transition. Each attempt
    re-truncates `table` first so a transient success before the real cutoff cannot leave rows
    that a later, correctly-failing attempt would be credited for leaving absent.
    """
    deadline = time.monotonic() + timeout_s
    while True:
        cur.execute(f"TRUNCATE TABLE {table}")
        try:
            cur.execute(
                "SELECT aws_s3.table_import_from_s3(%s, %s, %s, "
                "aws_commons.create_s3_uri(%s, %s, %s))",
                (table, "", "(format csv, header true)", bucket, key, region),
            )
        except Exception as e:  # noqa: BLE001 - native protocol error surface varies by version
            return e
        if time.monotonic() >= deadline:
            raise AssertionError(
                f"import against {table!r} kept succeeding {timeout_s}s after the role "
                "association was removed from AssociatedRoles -- the control-plane removal "
                "never took effect on the data plane within the window"
            )
        time.sleep(interval_s)


def _import_ready(cur, table, bucket, key, region, timeout_s=120.0, interval_s=10.0):
    """Retry the import while RDS's own credentials cache catches up to the DescribeDBInstances
    ACTIVE status it already reported for the role association: 'credentials stored with the
    database instance can't be accessed' for tens of seconds after ACTIVE. Any other error is a
    genuine failure and is not retried."""
    deadline = time.monotonic() + timeout_s
    last_err = None
    while time.monotonic() < deadline:
        try:
            cur.execute(
                "SELECT aws_s3.table_import_from_s3(%s, %s, %s, "
                "aws_commons.create_s3_uri(%s, %s, %s))",
                (table, "", "(format csv, header true)", bucket, key, region),
            )
            return
        except Exception as e:  # noqa: BLE001 - narrowed by the message check below
            if "credentials stored with the database instance" not in str(e):
                raise
            last_err = e
            time.sleep(interval_s)
    raise AssertionError(f"import against {table!r} still lacked usable credentials after {timeout_s}s: {last_err}")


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
    # S3 refuses an explicit LocationConstraint for us-east-1, its default region.
    if ctx.region != "us-east-1":
        kwargs["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(Bucket=name, **kwargs)
    s3.put_bucket_tagging(Bucket=name, Tagging={"TagSet": _MANAGED_TAGS})

    def _cleanup():
        objs = s3.list_objects_v2(Bucket=name).get("Contents", [])
        if objs:
            failed = s3.delete_objects(Bucket=name, Delete={"Objects": [{"Key": o["Key"]} for o in objs]}).get("Errors")
            if failed:
                raise RuntimeError(f"DeleteObjects left {len(failed)} object(s): {failed[:3]}")
        s3.delete_bucket(Bucket=name)

    ctx.on_cleanup(_cleanup)
    return name


def _put_csv(ctx, bucket, key, rows):
    ctx.client("s3").put_object(Bucket=bucket, Key=key, Body=("\n".join(rows) + "\n").encode("utf-8"))


def _create_s3_role(ctx, bucket, actions, trust_service="rds.amazonaws.com"):
    iam = ctx.client("iam")
    role_name = ctx.unique_name("sim2real-rdss3-role-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": trust_service}, "Action": "sts:AssumeRole"}],
    }
    role = iam.create_role(RoleName=role_name, AssumeRolePolicyDocument=json.dumps(trust), Tags=_MANAGED_TAGS)
    role_arn = role["Role"]["Arn"]
    policy_name = f"{role_name}-policy"
    policy_doc = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Action": actions,
            "Resource": [f"arn:aws:s3:::{bucket}", f"arn:aws:s3:::{bucket}/*"],
        }],
    }
    iam.put_role_policy(RoleName=role_name, PolicyName=policy_name, PolicyDocument=json.dumps(policy_doc))

    def _cleanup():
        iam.delete_role_policy(RoleName=role_name, PolicyName=policy_name)
        iam.delete_role(RoleName=role_name)

    ctx.on_cleanup(_cleanup)
    return role_arn


def _admin_password():
    return "S2r" + uuid.uuid4().hex[:16] + "!Aa"


def _open_ingress_sg(ctx, port, deadline):
    ec2 = ctx.client("ec2")
    vpcs = ec2.describe_vpcs(Filters=[{"Name": "vpc-id", "Values": [ctx.network().vpc_id]}])["Vpcs"]
    if not vpcs:
        raise AssertionError(
            "the run's shared network VPC is not found; cannot provision an RDS instance for a "
            "native PostgreSQL protocol round-trip"
        )
    vpc_id = vpcs[0]["VpcId"]
    sg_id = _own_ingress_sg(ctx, ec2, vpc_id, port, deadline)
    return sg_id


def _create_postgres_instance(ctx, sg_id, deadline):
    rds = ctx.client("rds")
    db_id = ctx.unique_name("sim2real-rdss3-pg-")
    password = _admin_password()
    subnet_group = _network_db_subnet_group(ctx, rds, deadline)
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
        Tags=_MANAGED_TAGS,
        DBSubnetGroupName=subnet_group,
    )
    ctx.on_cleanup(lambda: rds.delete_db_instance(DBInstanceIdentifier=db_id, SkipFinalSnapshot=True))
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
    raise AssertionError(f"could not connect to RDS PostgreSQL instance within {timeout_s}s: {last_err}")


def _add_role_and_wait(ctx, db_id, role_arn, feature_name, deadline, timeout_s=600):
    rds = ctx.client("rds")
    rds.add_role_to_db_instance(DBInstanceIdentifier=db_id, RoleArn=role_arn, FeatureName=feature_name)

    # The instance refuses a removal while it is still applying another role change; that is retried.
    ctx.on_cleanup(lambda: _retry_busy(
        lambda: rds.remove_role_from_db_instance(
            DBInstanceIdentifier=db_id, RoleArn=role_arn, FeatureName=feature_name),
        ("InvalidDBInstanceState",), ("DBInstanceNotFound", "DBInstanceRoleNotFound"), deadline,
    ))

    def _probe():
        roles = rds.describe_db_instances(DBInstanceIdentifier=db_id)["DBInstances"][0].get("AssociatedRoles", [])
        for r in roles:
            if r["RoleArn"] == role_arn and r["FeatureName"] == feature_name:
                return r
        return None

    role = _poll_until(
        _probe,
        lambda r: r is not None and r["Status"] in ("ACTIVE", "INVALID"),
        timeout_s=timeout_s,
        interval_s=10,
        desc="role association status",
    )
    assert role["Status"] == "ACTIVE", f"expected role association ACTIVE, got {role['Status']}"
    return role


def _remove_role_and_wait(ctx, db_id, role_arn, feature_name, timeout_s=300):
    rds = ctx.client("rds")
    rds.remove_role_from_db_instance(DBInstanceIdentifier=db_id, RoleArn=role_arn, FeatureName=feature_name)

    def _probe():
        roles = rds.describe_db_instances(DBInstanceIdentifier=db_id)["DBInstances"][0].get("AssociatedRoles", [])
        return any(r["RoleArn"] == role_arn and r["FeatureName"] == feature_name for r in roles)

    _poll_until(_probe, lambda present: not present, timeout_s=timeout_s, interval_s=10, desc="role disassociation")


def _own_ingress_sg(ctx, ec2, vpc_id, port, deadline):
    """A security group of this check's own in the run's VPC that admits only the in-VPC runner on
    ``port``; the network's own groups are never changed."""
    name = ctx.unique_name("sim2real-rds-s3-sg-")
    sg_id = ec2.create_security_group(
        GroupName=name,
        Description="sim2real rds s3 check",
        VpcId=vpc_id,
        TagSpecifications=[
            {"ResourceType": "security-group", "Tags": [{"Key": "Name", "Value": name}]}
        ],
    )["GroupId"]
    # A deleted instance's network interfaces can hold the group for a while.
    ctx.on_cleanup(lambda: _retry_busy(lambda: ec2.delete_security_group(GroupId=sg_id),
                                       ("DependencyViolation",), ("InvalidGroup.NotFound",), deadline))
    ec2.authorize_security_group_ingress(GroupId=sg_id, IpPermissions=[ctx.private_ingress(port)])
    return sg_id


def _network_db_subnet_group(ctx, client, deadline) -> str:
    """A DB subnet group over the check's own private S3-routed subnets, deleted once nothing uses it."""
    subnet_ids = _private_s3_subnets(ctx, ctx.client("ec2"), deadline)
    name = ctx.unique_name("sim2real-net-dbsg-")
    client.create_db_subnet_group(
        DBSubnetGroupName=name,
        DBSubnetGroupDescription="sim2real private S3-routed subnets",
        SubnetIds=subnet_ids,
        Tags=[{"Key": "sim2real:managed", "Value": "true"}],
    )
    # The group stays in use until the instance being deleted has released it.
    ctx.on_cleanup(
        lambda: _retry_busy(
            lambda: client.delete_db_subnet_group(DBSubnetGroupName=name),
            ("InvalidDBSubnetGroupStateFault", "InvalidDBSubnetGroupState"),
            ("DBSubnetGroupNotFoundFault",),
            deadline,
        )
    )
    return name


#: The suite's cleanup budget (1800 s); every teardown of one run shares one deadline in it.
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
            {"Key": "Name", "Value": ctx.unique_name("sim2real-rds-s3-rtb-")}]}],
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
                    {"Key": "Name", "Value": ctx.unique_name("sim2real-rds-s3-subnet-")}]}],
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
