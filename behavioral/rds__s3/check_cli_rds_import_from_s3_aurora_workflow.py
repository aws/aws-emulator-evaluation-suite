"""cli-rds-import-from-s3-aurora-workflow."""

from __future__ import annotations

import ipaddress
import json
import os
import secrets
import string
import subprocess
import tempfile
import time
from typing import Any

from botocore.exceptions import ClientError

from behavioral_harness import tags
from fidelity_tests_runner import require_tools

CHECK = "cli-rds-import-from-s3-aurora-workflow"
GROUP = "cli-script"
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


@tags(
    "axis:happy-path",
    "cap:c2",
    "cap:c4",
    "concern:data-plane",
    "concern:e2e",
    "dp:native",
    "net:private",
    "plane:data",
)
def run(ctx) -> None:
    """A CSV uploaded to S3 by a CLI script is imported into a live Aurora PostgreSQL cluster by
    aws_s3.table_import_from_s3 through an associated s3Import IAM role, and the rows read back
    exactly; no credential appears in SQL."""
    import psycopg
    require_tools("aws")

    rds = ctx.client("rds")
    ctx.client("s3")

    vpc_id = ctx.network().vpc_id
    deadline = _cleanup_deadline()

    bucket = _create_bucket(ctx)
    sg_id = _create_db_sg(ctx, vpc_id, 5432, deadline)
    role_arn = _create_s3_import_role(ctx, bucket)
    subnet_group = _create_subnet_group(ctx, deadline)

    csv_body = "id,name\n1,alice\n2,bob\n"
    csv_key = "sim2real-import.csv"
    with tempfile.NamedTemporaryFile(mode="w", suffix=".csv", delete=False) as f:
        f.write(csv_body)
        local_csv = f.name
    try:
        _run_shell(
            ctx,
            ["aws", "s3", "cp", local_csv, f"s3://{bucket}/{csv_key}"],
            timeout_s=30.0,
        )
    finally:
        os.unlink(local_csv)

    master_user = "sim2realadmin"
    # Fresh per run, never a literal.
    master_password = "S2r" + "".join(
        secrets.choice(string.ascii_letters + string.digits) for _ in range(29)
    )
    cluster_id = ctx.unique_name("sim2real-aurora-")
    rds.create_db_cluster(
        DBClusterIdentifier=cluster_id,
        Engine="aurora-postgresql",
        MasterUsername=master_user,
        MasterUserPassword=master_password,
        DBSubnetGroupName=subnet_group,
        VpcSecurityGroupIds=[sg_id],
        BackupRetentionPeriod=1,
        Tags=[{"Key": "sim2real", "Value": "true"}],
    )
    ctx.on_cleanup(
        lambda: _delete_cluster_and_wait(rds, deadline,
            DBClusterIdentifier=cluster_id, SkipFinalSnapshot=True
        )
    )

    instance_id = ctx.unique_name("sim2real-aurora-inst-")
    rds.create_db_instance(
        DBInstanceIdentifier=instance_id,
        DBClusterIdentifier=cluster_id,
        Engine="aurora-postgresql",
        DBInstanceClass="db.t3.medium",
        PubliclyAccessible=False,
        Tags=[{"Key": "sim2real", "Value": "true"}],
    )
    ctx.on_cleanup(lambda: _delete_instance_and_wait_gone(ctx, instance_id, deadline))

    _poll_until(
        lambda: rds.describe_db_instances(DBInstanceIdentifier=instance_id)[
            "DBInstances"
        ][0]["DBInstanceStatus"],
        lambda status: status == "available",
        timeout_s=_budget_s(ctx, 1800.0),
        interval_s=_POLL_INTERVAL_S,
        desc=f"aurora instance {instance_id} available",
        ctx=ctx,
    )
    cluster = rds.describe_db_clusters(DBClusterIdentifier=cluster_id)["DBClusters"][0]
    endpoint, port = ctx.endpoint_host(cluster["Endpoint"], cluster["Port"])
    _associate_s3_import_role(ctx, rds, cluster_id, role_arn)

    conn = _connect_with_retry(
        psycopg, endpoint, master_user, master_password, port=port, timeout_s=_budget_s(ctx, 600.0), ctx=ctx
    )
    try:
        conn.autocommit = True
        with conn.cursor() as cur:
            cur.execute("CREATE EXTENSION IF NOT EXISTS aws_s3 CASCADE;")
            cur.execute("DROP TABLE IF EXISTS sim2real_import_tbl;")
            cur.execute("CREATE TABLE sim2real_import_tbl (id integer, name text);")
            # The engine picks up a just-associated role's credentials a few minutes after the
            # association reads ACTIVE, so the import is retried while it reports none.
            import_deadline = time.monotonic() + _budget_s(ctx, 600.0)
            while True:
                try:
                    cur.execute(
                        "SELECT aws_s3.table_import_from_s3("
                        "  %s, %s, %s, %s, %s, %s"
                        ");",
                        (
                            "sim2real_import_tbl",
                            "",
                            "(format csv, header true)",
                            bucket,
                            csv_key,
                            ctx.region,
                        ),
                    )
                    break
                except psycopg.errors.InternalError_ as exc:
                    if not any(
                        m in str(exc)
                        for m in (
                            "unable to access credentials",
                            "credentials stored with the database instance",
                        )
                    ):
                        raise
                    if time.monotonic() >= import_deadline:
                        if _budget_spent(ctx):
                            raise TimeoutError(
                                "aws_s3.table_import_from_s3 seeing the role credentials: the run budget ended first; not graded"
                            ) from exc
                        raise
                    time.sleep(_POLL_INTERVAL_S)
            cur.execute("SELECT id, name FROM sim2real_import_tbl ORDER BY id;")
            rows = cur.fetchall()
    finally:
        conn.close()

    assert rows == [(1, "alice"), (2, "bob")], f"unexpected imported rows: {rows!r}"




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


def _poll_until(probe, predicate, *, timeout_s=60.0, interval_s=3.0, desc="condition", ctx=None):
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if predicate(last):
            return last
        time.sleep(interval_s)
    if ctx is not None and _budget_spent(ctx):
        raise TimeoutError(f"{desc}: the run budget ended first; not graded")
    raise AssertionError(
        f"{desc} not satisfied within {timeout_s}s (last observed: {last})"
    )


def _create_bucket(ctx) -> str:
    s3 = ctx.client("s3")
    name = ctx.unique_name("sim2real-aurora-s3import-")
    kwargs: dict[str, Any] = {}
    if ctx.region != "us-east-1":
        # us-east-1 is the one region CreateBucket rejects a LocationConstraint for;
        # this is an S3 API quirk, not a pin to any particular target region.
        kwargs["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(Bucket=name, **kwargs)

    def _cleanup():
        resp = s3.list_objects_v2(Bucket=name)
        for obj in resp.get("Contents", []):
            s3.delete_object(Bucket=name, Key=obj["Key"])
        s3.delete_bucket(Bucket=name)

    ctx.on_cleanup(_cleanup)
    return name


def _create_db_sg(ctx, vpc_id: str, port: int, deadline) -> str:
    ec2 = ctx.client("ec2")
    name = ctx.unique_name("sim2real-aurora-sg-")
    sg = ec2.create_security_group(
        GroupName=name,
        Description="sim2real behavioral check: allow Aurora PostgreSQL from test runner",
        VpcId=vpc_id,
        TagSpecifications=[
            {"ResourceType": "security-group", "Tags": [{"Key": "Name", "Value": name}]}
        ],
    )
    sg_id = sg["GroupId"]
    # The instance's ENIs release the group after it is deleted.
    ctx.on_cleanup(lambda: _retry_busy(
        lambda: ec2.delete_security_group(GroupId=sg_id),
        ("DependencyViolation",), ("InvalidGroup.NotFound",), deadline,
    ))
    ec2.authorize_security_group_ingress(GroupId=sg_id, IpPermissions=[ctx.private_ingress(port)])
    return sg_id


def _create_s3_import_role(ctx, bucket: str) -> str:
    """An IAM role RDS assumes to read *bucket*; its teardown is registered at creation."""
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-aurora-s3import-")[:64]
    role_arn = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{
                "Effect": "Allow",
                "Principal": {"Service": "rds.amazonaws.com"},
                "Action": "sts:AssumeRole",
            }],
        }),
        Tags=[{"Key": "sim2real", "Value": "true"}],
    )["Role"]["Arn"]

    def _cleanup():
        # The role delete runs even if the policy delete fails; either failure propagates.
        try:
            try:
                iam.delete_role_policy(RoleName=name, PolicyName="s3-import")
            except iam.exceptions.NoSuchEntityException:
                pass
        finally:
            try:
                iam.delete_role(RoleName=name)
            except iam.exceptions.NoSuchEntityException:
                pass

    ctx.on_cleanup(_cleanup)
    iam.put_role_policy(
        RoleName=name,
        PolicyName="s3-import",
        PolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [
                {"Effect": "Allow", "Action": "s3:GetObject",
                 "Resource": f"arn:aws:s3:::{bucket}/*"},
                {"Effect": "Allow", "Action": "s3:ListBucket",
                 "Resource": f"arn:aws:s3:::{bucket}"},
            ],
        }),
    )
    return role_arn


def _associate_s3_import_role(ctx, rds, cluster_id: str, role_arn: str) -> None:
    """Associate *role_arn* with the cluster for s3Import and wait until it is ACTIVE. A fresh
    role can be refused until IAM has propagated it, so the association is retried briefly."""
    deadline = time.monotonic() + _budget_s(ctx, 120.0)
    while True:
        try:
            rds.add_role_to_db_cluster(
                DBClusterIdentifier=cluster_id, RoleArn=role_arn, FeatureName="s3Import"
            )
            break
        except ClientError as exc:
            code = exc.response.get("Error", {}).get("Code", "")
            if code not in ("InvalidParameterValue", "InvalidDBClusterStateFault"):
                raise
            if time.monotonic() >= deadline:
                if _budget_spent(ctx):
                    raise TimeoutError(f"AddRoleToDBCluster on {cluster_id} accepted: the run budget ended first; not graded") from exc
                raise
            time.sleep(_POLL_INTERVAL_S)
    ctx.on_cleanup(lambda: _remove_role(rds, cluster_id, role_arn))

    def _status():
        roles = rds.describe_db_clusters(DBClusterIdentifier=cluster_id)["DBClusters"][0].get(
            "AssociatedRoles", []
        )
        return next((r.get("Status") for r in roles if r.get("RoleArn") == role_arn), None)

    _poll_until(
        _status,
        lambda status: status == "ACTIVE",
        timeout_s=_budget_s(ctx, 600.0),
        interval_s=_POLL_INTERVAL_S,
        desc=f"s3Import role association on {cluster_id} ACTIVE",
        ctx=ctx,
    )


def _remove_role(rds, cluster_id: str, role_arn: str) -> None:
    """Remove the role association; a cluster or association already gone is fine."""
    try:
        rds.remove_role_from_db_cluster(
            DBClusterIdentifier=cluster_id, RoleArn=role_arn, FeatureName="s3Import"
        )
    except (rds.exceptions.DBClusterNotFoundFault, rds.exceptions.DBClusterRoleNotFoundFault):
        pass


def _create_subnet_group(ctx, deadline) -> str:
    rds = ctx.client("rds")
    subnet_ids = _private_s3_subnets(ctx, ctx.client("ec2"), deadline)
    name = ctx.unique_name("sim2real-aurora-subnetgrp-")
    rds.create_db_subnet_group(
        DBSubnetGroupName=name,
        DBSubnetGroupDescription="sim2real behavioral check subnet group",
        SubnetIds=subnet_ids,
    )
    ctx.on_cleanup(lambda: _retry_busy(
        lambda: rds.delete_db_subnet_group(DBSubnetGroupName=name),
        ("InvalidDBSubnetGroupStateFault",), ("DBSubnetGroupNotFoundFault",), deadline,
    ))
    return name


def _delete_instance_and_wait_gone(ctx, instance_id: str, deadline) -> None:
    rds = ctx.client("rds")
    _retry_busy(
        lambda: rds.delete_db_instance(DBInstanceIdentifier=instance_id),
        ("InvalidDBInstanceState",), ("DBInstanceNotFound",), deadline,
    )
    _wait_gone(lambda: rds.describe_db_instances(DBInstanceIdentifier=instance_id),
               ("DBInstanceNotFound",), deadline, f"aurora instance {instance_id}")


def _connect_with_retry(
    psycopg_module, endpoint: str, user: str, password: str, *, port: int, timeout_s: float, ctx=None
):
    deadline = time.monotonic() + timeout_s
    last_exc: Exception | None = None
    while time.monotonic() < deadline:
        try:
            return psycopg_module.connect(
                host=endpoint,
                port=port,
                dbname="postgres",
                user=user,
                password=password,
                sslmode="require",
                connect_timeout=10,
                cursor_factory=psycopg_module.ClientCursor,
            )
        except Exception as exc:  # noqa: BLE001 - network flakiness while SG/DNS propagates
            last_exc = exc
            time.sleep(_POLL_INTERVAL_S)
    if ctx is not None and _budget_spent(ctx):
        raise TimeoutError(f"connection to Aurora endpoint {endpoint}: the run budget ended first; not graded") from last_exc
    raise AssertionError(
        f"could not connect to Aurora endpoint {endpoint} within {timeout_s}s: {last_exc}"
    )


def _delete_cluster_and_wait(rds, deadline, **kwargs) -> None:
    """Delete a DB cluster and wait until it is gone, so the teardowns after it succeed."""
    cluster_id = kwargs["DBClusterIdentifier"]
    _retry_busy(lambda: rds.delete_db_cluster(**kwargs),
                ("InvalidDBClusterStateFault",), ("DBClusterNotFoundFault",), deadline)
    _wait_gone(lambda: rds.describe_db_clusters(DBClusterIdentifier=cluster_id),
               ("DBClusterNotFoundFault",), deadline, f"aurora cluster {cluster_id}")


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
