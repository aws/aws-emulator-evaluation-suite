"""rds-postgres-aws-s3-extension-import-positive."""
from __future__ import annotations

import ipaddress
import json
import re
import time

from botocore.exceptions import ClientError
import uuid

from behavioral_harness import tags
from fidelity_tests_runner import RequiredToolMissing

CHECK = "rds-postgres-aws-s3-extension-import-positive"
GROUP = "data-import"
SERVICES = ["rds", "s3"]


@tags("axis:happy-path", "cap:c3", "cap:c4", "concern:data-plane", "concern:e2e", "dp:native", "net:private", "plane:data")
def run(ctx) -> None:
    """aws_s3.table_import_from_s3 on an RDS for PostgreSQL instance imports an S3 CSV object into a table."""
    s3 = ctx.client("s3")

    bucket = _create_bucket(ctx)
    key = "imports/rows.csv"
    s3.put_object(Bucket=bucket, Key=key, Body=b"1,alpha\n2,beta\n3,gamma\n")

    role_arn = _create_s3_import_role(ctx, bucket, actions=["s3:GetObject", "s3:ListBucket"])
    sg_id = _create_db_security_group(ctx, 5432)
    instance = _create_postgres_instance(ctx, sg_id)
    _add_role_to_instance(ctx, instance["id"], role_arn)

    rows = _postgres_import_from_s3(ctx, instance["host"], instance["port"], instance["password"], bucket, key)
    expected = [(1, "alpha"), (2, "beta"), (3, "gamma")]
    assert rows == expected, f"expected {expected} imported via aws_s3.table_import_from_s3, got {rows}"


def _poll_until(probe, predicate, *, timeout_s=1200.0, interval_s=20.0):
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if predicate(last):
            return last
        time.sleep(interval_s)
    raise AssertionError(f"condition not met within {timeout_s}s; last={last!r}")


def _empty_bucket(s3, name):
    paginator = s3.get_paginator("list_objects_v2")
    for page in paginator.paginate(Bucket=name):
        objs = [{"Key": o["Key"]} for o in page.get("Contents", [])]
        if objs:
            s3.delete_objects(Bucket=name, Delete={"Objects": objs})


def _create_bucket(ctx):
    s3 = ctx.client("s3")
    name = ctx.unique_name("sim2real-rds-pgimport-")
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
    role_name = ctx.unique_name("sim2real-rds-pg-s3import-role-")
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
    ctx.on_cleanup(lambda: ec2.delete_security_group(GroupId=sg_id))
    return sg_id


def _create_postgres_instance(ctx, sg_id):
    rds = ctx.client("rds")
    instance_id = ctx.unique_name("sim2real-rds-pg-")
    password = f"Sim2Real{uuid.uuid4().hex[:12]}!"
    subnet_group = _network_db_subnet_group(ctx, rds)
    rds.create_db_instance(
        DBInstanceIdentifier=instance_id,
        Engine="postgres",
        DBInstanceClass="db.t3.micro",
        AllocatedStorage=20,
        MasterUsername="sim2real",
        MasterUserPassword=password,
        VpcSecurityGroupIds=[sg_id],
        PubliclyAccessible=False,
        BackupRetentionPeriod=1,
        Tags=[{"Key": "sim2real", "Value": "rds-s3-behavioral"}],
        DBSubnetGroupName=subnet_group,
    )
    ctx.on_cleanup(lambda: _delete_instance_and_wait(rds, DBInstanceIdentifier=instance_id, SkipFinalSnapshot=True))
    inst = _poll_until(
        lambda: rds.describe_db_instances(DBInstanceIdentifier=instance_id)["DBInstances"][0],
        lambda i: i["DBInstanceStatus"] == "available",
        timeout_s=1200,
        interval_s=20,
    )
    return {
        "id": instance_id,
        "password": password,
        "host": inst["Endpoint"]["Address"],
        "port": inst["Endpoint"]["Port"],
    }


def _add_role_to_instance(ctx, instance_id, role_arn):
    # bounded poll for ACTIVE also covers IAM role/policy propagation into the RDS
    # control plane; no separate fixed sleep is needed ahead of this.
    rds = ctx.client("rds")
    rds.add_role_to_db_instance(DBInstanceIdentifier=instance_id, RoleArn=role_arn, FeatureName="s3Import")
    ctx.on_cleanup(lambda: rds.remove_role_from_db_instance(DBInstanceIdentifier=instance_id, RoleArn=role_arn, FeatureName="s3Import"))
    _poll_until(
        lambda: rds.describe_db_instances(DBInstanceIdentifier=instance_id)["DBInstances"][0],
        lambda i: any(r["RoleArn"] == role_arn and r["Status"] == "ACTIVE" for r in i.get("AssociatedRoles", [])),
        timeout_s=300,
        interval_s=10,
    )


# Even after RDS reports the role association Status as ACTIVE (see _add_role_to_instance),
# the instance's internal credential cache for the s3Import feature can lag behind that
# describe response: real AWS answers "The credentials stored with the database instance
# can't be accessed... feature-name: s3Import" for a further window. Bound the retry on that
# specific, named failure only; any other error fails the check immediately.
_S3IMPORT_CREDENTIAL_LAG = "feature-name: s3Import"


def _postgres_import_from_s3(ctx, host, port, password, bucket, key, region=None, timeout_s=180.0, interval_s=15.0):
    try:
        import psycopg  # type: ignore
    except ImportError:
        psycopg = None
    if psycopg is not None:
        deadline = time.monotonic() + timeout_s
        last_err = None
        while time.monotonic() < deadline:
            host_dial, port_dial = ctx.endpoint_host(host, int(port))
            conn = psycopg.connect(host=host_dial, port=port_dial, user="sim2real", password=password, dbname="postgres", connect_timeout=30, cursor_factory=psycopg.ClientCursor)
            try:
                conn.autocommit = True
                with conn.cursor() as cur:
                    cur.execute("CREATE EXTENSION IF NOT EXISTS aws_s3 CASCADE")
                    cur.execute("CREATE TABLE IF NOT EXISTS t1 (id INT, val TEXT)")
                    try:
                        cur.execute(
                            "SELECT aws_s3.table_import_from_s3(%s, %s, %s, %s, %s, %s)",
                            ("t1", "", "(FORMAT csv)", bucket, key, ctx.region),
                        )
                    except psycopg.Error as e:
                        if _S3IMPORT_CREDENTIAL_LAG not in str(e):
                            raise
                        last_err = e
                        conn.rollback()
                        time.sleep(interval_s)
                        continue
                    cur.execute("SELECT id, val FROM t1 ORDER BY id")
                    return cur.fetchall()
            finally:
                conn.close()
        raise AssertionError(f"s3Import role credentials never became usable within {timeout_s}s; last={last_err!r}")
    import shutil
    import subprocess

    psql_bin = shutil.which("psql")
    if psql_bin is None:
        raise RequiredToolMissing(['psycopg', 'psql'])
    setup_sql = "CREATE EXTENSION IF NOT EXISTS aws_s3 CASCADE;CREATE TABLE IF NOT EXISTS t1 (id INT, val TEXT);"
    import_sql = f"SELECT aws_s3.table_import_from_s3('t1', '', '(FORMAT csv)', '{bucket}', '{key}', '{ctx.region}');"
    select_sql = "SELECT id, val FROM t1 ORDER BY id;"
    env = dict(ctx.subprocess_env())
    env["PGPASSWORD"] = password
    host_dial, port_dial = ctx.endpoint_host(host, int(port))
    psql_args = [psql_bin, "-h", host_dial, "-p", str(port_dial), "-U", "sim2real", "-d", "postgres", "-t", "-A", "-F", ","]

    def _run(sql):
        return subprocess.run(psql_args + ["-c", sql], text=True, check=True, capture_output=True, env=env, timeout=60)

    _run(setup_sql)
    deadline = time.monotonic() + timeout_s
    last_err = None
    while time.monotonic() < deadline:
        try:
            _run(import_sql)
            break
        except subprocess.CalledProcessError as e:
            if _S3IMPORT_CREDENTIAL_LAG not in (e.stderr or ""):
                raise
            last_err = e.stderr
            time.sleep(interval_s)
    else:
        raise AssertionError(f"s3Import role credentials never became usable within {timeout_s}s; last={last_err!r}")

    result = _run(select_sql)
    rows = []
    for line in result.stdout.strip().splitlines():
        m = re.match(r"^(\d+),(.+)$", line.strip())
        if m:
            rows.append((int(m.group(1)), m.group(2)))
    return rows


def _delete_instance_and_wait(rds, **kwargs) -> None:
    """Delete a DB instance and wait until it is gone, so the teardowns after it succeed."""
    rds.delete_db_instance(**kwargs)
    rds.get_waiter("db_instance_deleted").wait(
        DBInstanceIdentifier=kwargs["DBInstanceIdentifier"], WaiterConfig={"Delay": 2, "MaxAttempts": 600}
    )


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
