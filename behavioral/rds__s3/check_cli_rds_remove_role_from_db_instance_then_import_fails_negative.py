"""cli-rds-remove-role-from-db-instance-then-import-fails-negative."""
from __future__ import annotations

import ipaddress
import json
import os
import secrets
import subprocess
import tempfile
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags
from fidelity_tests_runner import RequiredToolMissing, require_tools

CHECK = "cli-rds-remove-role-from-db-instance-then-import-fails-negative"
GROUP = "permission-boundary"
SERVICES = ["rds", "s3"]


@tags("axis:rejection", "cap:c3", "cap:c4", "concern:data-plane", "concern:e2e", "concern:negative-classes", "dp:native", "net:private", "plane:data")
def run(ctx) -> None:
    """aws_s3.table_import_from_s3 over PostgreSQL succeeds with the S3-access role attached; after
    `aws rds remove-role-from-db-instance` (CLI) detaches only that role, the same import fails
    and no rows land in the target table."""
    try:
        import psycopg  # noqa: F401
    except ImportError:
        raise RequiredToolMissing(['psycopg'])
    require_tools("aws")

    rds = ctx.client("rds")
    s3 = ctx.client("s3")
    iam = ctx.client("iam")
    ec2 = ctx.client("ec2")

    bucket = _create_bucket(ctx, s3)
    csv_key = "import-test/rows.csv"
    s3.put_object(Bucket=bucket, Key=csv_key, Body=b"1,alpha\n2,beta\n3,gamma\n")

    role_arn = _create_s3_import_role(ctx, iam, bucket)
    deadline = _cleanup_deadline()
    sg_id = _create_db_security_group(ctx, ec2, deadline)

    db_id = ctx.unique_name("sim2real-rdsrmrole-")
    password = _db_password()
    _create_db_instance(ctx, rds, ec2, db_id, password, [sg_id], deadline)

    _run_aws(
        ctx, "rds", "add-role-to-db-instance",
        "--db-instance-identifier", db_id, "--feature-name", "s3Import", "--role-arn", role_arn,
    )
    instance = _wait_until(
        lambda: rds.describe_db_instances(DBInstanceIdentifier=db_id)["DBInstances"][0],
        lambda inst: any(
            r["RoleArn"] == role_arn and r["FeatureName"] == "s3Import" and r.get("Status") == "ACTIVE"
            for r in inst.get("AssociatedRoles", [])
        ),
        timeout_s=300,
        interval_s=10,
        desc=f"role {role_arn} ACTIVE on {db_id} for feature s3Import",
    )
    endpoint = instance["Endpoint"]
    endpoint_address_dial, endpoint_port_dial = ctx.endpoint_host(endpoint["Address"], int(endpoint["Port"]))
    conn = _connect(endpoint_address_dial, endpoint_port_dial, password)

    # Positive control: with the role attached, the import genuinely succeeds. RDS reports
    # the association ACTIVE before the DB engine can actually reach the role's credentials,
    # so this retries only that specific transient window -- never the semantic failure under
    # test below.
    rows_ok = _import_from_s3_awaiting_role_activation(conn, "s2r_import_ok", bucket, csv_key, ctx.region)
    assert rows_ok == [(1, "alpha"), (2, "beta"), (3, "gamma")], f"positive-control import failed: {rows_ok}"

    _run_aws(
        ctx, "rds", "remove-role-from-db-instance",
        "--db-instance-identifier", db_id, "--feature-name", "s3Import", "--role-arn", role_arn,
    )
    _wait_until(
        lambda: rds.describe_db_instances(DBInstanceIdentifier=db_id)["DBInstances"][0],
        lambda inst: not any(
            r["RoleArn"] == role_arn and r["FeatureName"] == "s3Import" for r in inst.get("AssociatedRoles", [])
        ),
        timeout_s=300,
        interval_s=10,
        desc=f"role {role_arn} detached from {db_id}",
    )

    # Same bucket, same object, same network path, same connection -- only the role
    # association is now gone. The import must fail and leave the target table untouched.
    # Observed on real AWS: DescribeDBInstances drops the AssociatedRoles entry well before
    # the DB engine's own cached credentials for that role actually stop working, so the very
    # next import can still succeed. Poll for the transition instead of asserting on attempt one.
    raised = _await_import_blocked(conn, "s2r_import_fail", bucket, csv_key, ctx.region, timeout_s=300.0)
    assert raised is not None, "import unexpectedly succeeded after the IAM role was detached"

    with conn.cursor() as cur:
        cur.execute("SELECT count(*) FROM s2r_import_fail;")
        (count,) = cur.fetchone()
    assert count == 0, f"expected no rows imported after role removal, found {count}"

    # Restore: re-attach the identical role/feature pair and confirm the identical import
    # call now succeeds again -- the failure above was caused by the missing association,
    # not by some other change to the bucket/object/network path.
    _run_aws(
        ctx, "rds", "add-role-to-db-instance",
        "--db-instance-identifier", db_id, "--feature-name", "s3Import", "--role-arn", role_arn,
    )
    _wait_until(
        lambda: rds.describe_db_instances(DBInstanceIdentifier=db_id)["DBInstances"][0],
        lambda inst: any(
            r["RoleArn"] == role_arn and r["FeatureName"] == "s3Import" and r.get("Status") == "ACTIVE"
            for r in inst.get("AssociatedRoles", [])
        ),
        timeout_s=300,
        interval_s=10,
        desc=f"role {role_arn} re-ACTIVE on {db_id} for feature s3Import",
    )
    rows_restored = _import_from_s3_awaiting_role_activation(conn, "s2r_import_fail", bucket, csv_key, ctx.region)
    assert rows_restored == [(1, "alpha"), (2, "beta"), (3, "gamma")], (
        f"expected the identical import to succeed once the role was re-attached, got {rows_restored}"
    )
    conn.close()


# ===== CLI helpers =====

def _run_shell(ctx, command, *, env_extra=None, timeout_s=60.0, check=True, cwd=None):
    ctx.verify_account_safety()
    env = ctx.subprocess_env()
    if env_extra:
        env.update(env_extra)
    result = subprocess.run(
        command,
        shell=isinstance(command, str),
        env=env,
        capture_output=True,
        text=True,
        timeout=timeout_s,
        cwd=cwd,
    )
    if check and result.returncode != 0:
        raise AssertionError(
            f"Command failed (rc={result.returncode}):\n  cmd: {command}\n"
            f"  stderr: {result.stderr[-500:]}"
        )
    return result


def _run_script(ctx, script: str, *, timeout_s=120.0, check=True, env_extra=None):
    with tempfile.NamedTemporaryFile(mode="w", suffix=".sh", delete=False) as f:
        f.write("#!/bin/bash\nset -euo pipefail\n")
        f.write(script)
        script_path = f.name
    try:
        os.chmod(script_path, 0o755)
        return _run_shell(ctx, ["bash", script_path], timeout_s=timeout_s, check=check, env_extra=env_extra)
    finally:
        os.unlink(script_path)


def _run_aws(ctx, *args: str, timeout_s=30.0, check=True):
    proc = _run_shell(ctx, ["aws", "--output", "json", "--no-cli-pager", *args], timeout_s=timeout_s, check=check)
    if not proc.stdout.strip():
        return {}
    try:
        return json.loads(proc.stdout)
    except (json.JSONDecodeError, ValueError):
        return proc.stdout.strip()


# ===== resource helpers =====

def _wait_until(probe, predicate, *, timeout_s, interval_s=15.0, desc="condition"):
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if predicate(last):
            return last
        time.sleep(interval_s)
    raise AssertionError(f"timed out waiting for {desc}; last observed={last!r}")


def _db_password() -> str:
    raw = secrets.token_urlsafe(14).replace("-", "A").replace("_", "B")
    return "S2rRmRole1" + raw[:12]


def _create_bucket(ctx, s3):
    name = ctx.unique_name("sim2real-rds-s3import-rm-")
    kwargs = {"Bucket": name}
    if ctx.region != "us-east-1":
        kwargs["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**kwargs)
    ctx.on_cleanup(lambda: _empty_and_delete_bucket(s3, name))
    return name


def _empty_and_delete_bucket(s3, name):
    try:
        paginator = s3.get_paginator("list_objects_v2")
        for page in paginator.paginate(Bucket=name):
            objs = [{"Key": o["Key"]} for o in page.get("Contents", [])]
            if objs:
                failed = s3.delete_objects(Bucket=name, Delete={"Objects": objs}).get("Errors")
                if failed:
                    raise RuntimeError(f"DeleteObjects left {len(failed)} object(s): {failed[:3]}")
        s3.delete_bucket(Bucket=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _create_s3_import_role(ctx, iam, bucket):
    role_name = ctx.unique_name("sim2real-rds-s3import-rm-role-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Principal": {"Service": "rds.amazonaws.com"}, "Action": "sts:AssumeRole"}
        ],
    }
    role = iam.create_role(RoleName=role_name, AssumeRolePolicyDocument=json.dumps(trust))["Role"]
    ctx.on_cleanup(lambda: _delete_role(iam, role_name))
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
    iam.put_role_policy(RoleName=role_name, PolicyName="s3-import", PolicyDocument=json.dumps(policy))
    return role["Arn"]


def _delete_role(iam, role_name):
    try:
        for pol in iam.list_role_policies(RoleName=role_name).get("PolicyNames", []):
            iam.delete_role_policy(RoleName=role_name, PolicyName=pol)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchEntity":
            raise
    try:
        iam.delete_role(RoleName=role_name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchEntity":
            raise


def _create_db_security_group(ctx, ec2, deadline):
    vpcs = ec2.describe_vpcs(Filters=[{"Name": "vpc-id", "Values": [ctx.network().vpc_id]}])["Vpcs"]
    if not vpcs:
        raise AssertionError("no shared network VPC available to attach a test security group for the native SQL round-trip")
    vpc_id = vpcs[0]["VpcId"]
    name = ctx.unique_name("sim2real-rds-sg-rm-")
    sg = ec2.create_security_group(
        GroupName=name,
        Description="sim2real rds s3import remove-role test",
        VpcId=vpc_id,
        TagSpecifications=[{"ResourceType": "security-group", "Tags": [{"Key": "Name", "Value": name}]}],
    )
    sg_id = sg["GroupId"]
    # The instance's ENIs release the group after it is deleted.
    ctx.on_cleanup(lambda: _retry_busy(
        lambda: ec2.delete_security_group(GroupId=sg_id),
        ("DependencyViolation",), ("InvalidGroup.NotFound",), deadline,
    ))
    ec2.authorize_security_group_ingress(GroupId=sg_id, IpPermissions=[ctx.private_ingress(5432)])
    return sg_id


def _create_db_instance(ctx, rds, ec2, db_id, password, sg_ids, deadline):
    subnet_group = _network_db_subnet_group(ctx, rds, _private_s3_subnets(ctx, ec2, deadline), deadline)
    rds.create_db_instance(
        DBInstanceIdentifier=db_id,
        Engine="postgres",
        DBInstanceClass="db.t3.micro",
        AllocatedStorage=20,
        MasterUsername="s2radmin",
        MasterUserPassword=password,
        PubliclyAccessible=False,
        VpcSecurityGroupIds=sg_ids,
        StorageType="gp2",
        BackupRetentionPeriod=0,
        DBSubnetGroupName=subnet_group,
    )
    ctx.on_cleanup(lambda: _delete_db_instance(rds, db_id, deadline))
    return _wait_until(
        lambda: rds.describe_db_instances(DBInstanceIdentifier=db_id)["DBInstances"][0],
        lambda inst: inst["DBInstanceStatus"] == "available",
        timeout_s=1200,
        interval_s=20,
        desc=f"db instance {db_id} available",
    )


def _delete_db_instance(rds, db_id, deadline):
    _retry_busy(
        lambda: rds.delete_db_instance(DBInstanceIdentifier=db_id, SkipFinalSnapshot=True),
        ("InvalidDBInstanceState",), ("DBInstanceNotFound",), deadline,
    )
    _wait_gone(lambda: rds.describe_db_instances(DBInstanceIdentifier=db_id),
               ("DBInstanceNotFound",), deadline, f"DB instance {db_id}")


def _connect(host, port, password):
    import psycopg

    deadline = time.monotonic() + 180
    last_err = None
    while time.monotonic() < deadline:
        try:
            conn = psycopg.connect(
                host=host, port=port, dbname="postgres", user="s2radmin", password=password, connect_timeout=10,
                cursor_factory=psycopg.ClientCursor,
            )
            conn.autocommit = True
            with conn.cursor() as cur:
                cur.execute("CREATE EXTENSION IF NOT EXISTS aws_s3 CASCADE;")
            return conn
        except psycopg.OperationalError as err:
            last_err = err
            time.sleep(5)
    raise AssertionError(f"could not open native PostgreSQL connection to {host}:{port}: {last_err}")


def _import_from_s3(conn, table_name, bucket, key, region):
    with conn.cursor() as cur:
        cur.execute(f"DROP TABLE IF EXISTS {table_name};")
        cur.execute(f"CREATE TABLE {table_name} (id integer, label text);")
        cur.execute(
            "SELECT aws_s3.table_import_from_s3(%s, '', '(FORMAT csv)', %s, %s, %s);",
            (table_name, bucket, key, region),
        )
        cur.execute(f"SELECT id, label FROM {table_name} ORDER BY id;")
        return cur.fetchall()


def _import_from_s3_awaiting_role_activation(conn, table_name, bucket, key, region, *, timeout_s=180.0, interval_s=15.0):
    """RDS reports an AssociatedRoles entry ACTIVE before the DB engine can actually fetch that
    role's credentials -- observed directly against real AWS as a transient
    ``aws_s3.table_import_from_s3`` failure right after activation. Retry only that specific
    error, bounded, never the semantic failure this check exists to assert."""
    import psycopg

    deadline = time.monotonic() + timeout_s
    while True:
        try:
            return _import_from_s3(conn, table_name, bucket, key, region)
        except psycopg.errors.InternalError_ as err:
            if "credentials stored with the database instance" not in str(err) or time.monotonic() >= deadline:
                raise
            time.sleep(interval_s)


def _await_import_blocked(conn, table_name, bucket, key, region, *, timeout_s, interval_s=15.0):
    """Poll table_import_from_s3 until it starts failing, bounded by *timeout_s*. Raises the
    same AssertionError the caller would have written by hand if the import never blocks within
    the window -- real AWS lets the DB engine's already-fetched role credentials keep working for
    a while after DescribeDBInstances confirms the association is gone, so asserting failure on
    the very next attempt scores a correctly-behaving target as broken."""
    import psycopg

    deadline = time.monotonic() + timeout_s
    last_rows = None
    while True:
        try:
            last_rows = _import_from_s3(conn, table_name, bucket, key, region)
        except psycopg.Error as err:
            return err
        if time.monotonic() >= deadline:
            raise AssertionError(
                f"table_import_from_s3 kept succeeding for {timeout_s}s after the IAM role was "
                f"detached from the DB instance (last rows={last_rows}); the association removal "
                f"never took observable effect"
            )
        time.sleep(interval_s)


def _network_db_subnet_group(ctx, client, subnet_ids, deadline) -> str:
    """A DB subnet group over the check's private subnets, deleted once nothing uses it."""
    name = ctx.unique_name("sim2real-net-dbsg-")
    client.create_db_subnet_group(
        DBSubnetGroupName=name,
        DBSubnetGroupDescription="sim2real shared network",
        SubnetIds=subnet_ids,
        Tags=[{"Key": "sim2real:managed", "Value": "true"}],
    )
    ctx.on_cleanup(
        lambda: _retry_busy(
            lambda: client.delete_db_subnet_group(DBSubnetGroupName=name),
            ("InvalidDBSubnetGroupStateFault", "InvalidDBSubnetGroupState"),
            ("DBSubnetGroupNotFoundFault",),
            deadline,
        )
    )
    return name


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


def _wait_gone(describe, gone, deadline, what: str) -> None:
    """Poll *describe* every 2 s until it answers a *gone* code; raise at the shared deadline."""
    while True:
        try:
            describe()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in gone:
                return
            raise
        if time.monotonic() >= deadline():
            raise TimeoutError(f"{what} still exists at the cleanup deadline")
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
