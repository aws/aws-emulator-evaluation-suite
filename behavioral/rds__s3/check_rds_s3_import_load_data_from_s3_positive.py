"""rds-s3-import-load-data-from-s3-positive."""
from __future__ import annotations

import ipaddress
import json
import re
import shutil
import subprocess
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "rds-s3-import-load-data-from-s3-positive"
GROUP = "event-propagation"
SERVICES = ["rds", "s3"]


@tags("axis:happy-path", "cap:c3", "cap:c4", "concern:data-plane", "concern:e2e", "dp:native", "net:private", "plane:data")
def run(ctx) -> None:
    """With an s3Import-associated role, aws_s3.table_import_from_s3 on RDS for PostgreSQL reads a
    real S3 object and the row count matches the file, the native-protocol RDS-to-S3 import path."""
    have_driver = True
    try:
        import psycopg  # noqa: F401
    except ImportError:
        have_driver = False
    have_cli = shutil.which("psql") is not None
    if not have_driver and not have_cli:
        raise AssertionError(
            "neither psycopg nor the psql CLI is installed; cannot open a native PostgreSQL "
            "connection to the RDS instance to exercise the aws_s3 import data plane"
        )

    bucket = _create_bucket(ctx)
    key = "imports/data.csv"
    _put_csv(ctx, bucket, key, ["id,name", "1,alice", "2,bob"])
    role_arn = _create_s3_role(ctx, bucket, ["s3:GetObject", "s3:ListBucket"])
    sg_id = _open_ingress_sg(ctx, 5432)
    conn_info = _create_postgres_instance(ctx, sg_id)
    _add_role_and_wait(ctx, conn_info["db_id"], role_arn, "s3Import")

    if have_driver:
        conn = _wait_for_pg_connect(conn_info)
        try:
            cur = conn.cursor()
            cur.execute("CREATE EXTENSION IF NOT EXISTS aws_s3 CASCADE")
            cur.execute("CREATE TABLE t_import (id integer, name text)")
            _import_from_s3_with_retry(cur, bucket, key, ctx.region)
            cur.execute("SELECT id, name FROM t_import ORDER BY id")
            rows = cur.fetchall()
        finally:
            conn.close()
    else:
        rows = _load_data_via_psql_cli(conn_info, bucket, key, ctx.region, base_env=ctx.subprocess_env())

    assert rows == [(1, "alice"), (2, "bob")], f"unexpected imported rows: {rows}"


def _import_from_s3_with_retry(cur, bucket, key, region, timeout_s=180.0, interval_s=15.0):
    """RDS's AssociatedRoles status flips to ACTIVE before the instance's internal credential cache
    for that role is usable by aws_s3: AWS returns 'credentials stored with the database instance
    can't be accessed ... feature-name: s3Import' for a window after that. Bounded retry on that
    specific error only; anything else (a real permissions or data problem) raises."""
    import psycopg

    deadline = time.monotonic() + timeout_s
    while True:
        try:
            cur.execute(
                "SELECT aws_s3.table_import_from_s3(%s, %s, %s, "
                "aws_commons.create_s3_uri(%s, %s, %s))",
                ("t_import", "", "(format csv, header true)", bucket, key, region),
            )
            return
        except psycopg.Error as e:
            msg = str(e)
            if "s3Import" not in msg or "database instance" not in msg or time.monotonic() >= deadline:
                raise
            time.sleep(interval_s)


def _load_data_via_psql_cli(conn_info, bucket, key, region, timeout_s=180, interval_s=10, *, base_env):
    """Fallback data-plane path when psycopg isn't installed: drive the same aws_s3 import
    call through the psql CLI and parse its tabular output. Retries connection/warm-up
    failures; a query that connects but returns wrong data is a real assertion failure."""
    env = dict(base_env, PGPASSWORD=conn_info["password"], PGCONNECT_TIMEOUT="15")
    sql = (
        "CREATE EXTENSION IF NOT EXISTS aws_s3 CASCADE;"
        "CREATE TABLE IF NOT EXISTS t_import (id integer, name text);"
        f"SELECT aws_s3.table_import_from_s3('t_import', '', '(format csv, header true)', "
        f"aws_commons.create_s3_uri('{bucket}', '{key}', '{region}'));"
        "SELECT id, name FROM t_import ORDER BY id;"
    )
    deadline = time.monotonic() + timeout_s
    last_err = None
    proc = None
    while time.monotonic() < deadline:
        proc = subprocess.run(
            ["psql", "-h", conn_info["host"], "-p", str(conn_info["port"]), "-U", conn_info["user"],
             "-d", "postgres", "-v", "ON_ERROR_STOP=1", "-t", "-A", "-F", "|", "-c", sql],
            env=env, capture_output=True, text=True, timeout=60,
        )
        if proc.returncode == 0:
            break
        last_err = proc.stderr
        time.sleep(interval_s)
    else:
        raise AssertionError(f"could not connect/run via psql within {timeout_s}s: {last_err}")

    rows = []
    for line in proc.stdout.strip().splitlines():
        m = re.match(r"^(\d+)\|(.+)$", line.strip())
        if m:
            rows.append((int(m.group(1)), m.group(2)))
    return rows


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
        kwargs["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(Bucket=name, **kwargs)
    s3.put_bucket_tagging(Bucket=name, Tagging={"TagSet": [{"Key": "sim2real", "Value": "rds-s3-behavioral"}]})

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
    role = iam.create_role(
        RoleName=role_name,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": "rds-s3-behavioral"}],
    )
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


def _master_password():
    return "S2r" + uuid.uuid4().hex[:16] + "!Aa"


def _open_ingress_sg(ctx, port):
    ec2 = ctx.client("ec2")
    vpcs = ec2.describe_vpcs(Filters=[{"Name": "vpc-id", "Values": [ctx.network().vpc_id]}])["Vpcs"]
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
        Tags=[{"Key": "sim2real", "Value": "rds-s3-behavioral"}],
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


def _add_role_to_instance_with_retry(rds, db_id, role_arn, feature_name, timeout_s=90.0, interval_s=5.0):
    """IAM role/policy propagation is asynchronous: RDS can reject a just-created role with
    InvalidParameterValue for a short window before it can assume it. Bounded retry on that
    specific code only; anything else (a real misconfiguration) raises immediately."""
    deadline = time.monotonic() + timeout_s
    while True:
        try:
            rds.add_role_to_db_instance(DBInstanceIdentifier=db_id, RoleArn=role_arn, FeatureName=feature_name)
            return
        except ClientError as e:
            if e.response["Error"]["Code"] != "InvalidParameterValue" or time.monotonic() >= deadline:
                raise
            time.sleep(interval_s)


def _add_role_and_wait(ctx, db_id, role_arn, feature_name, timeout_s=600):
    rds = ctx.client("rds")
    _add_role_to_instance_with_retry(rds, db_id, role_arn, feature_name)

    def _cleanup():
        try:
            rds.remove_role_from_db_instance(DBInstanceIdentifier=db_id, RoleArn=role_arn, FeatureName=feature_name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in (
                "DBInstanceNotFound",
                "DBInstanceRoleNotFound",
            ):
                raise

    ctx.on_cleanup(_cleanup)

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
