"""deploy-rds-instance-missing-associated-role-negative."""
from __future__ import annotations

import ipaddress
import json
import time
from pathlib import Path
from typing import Any

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-rds-instance-missing-associated-role-negative"
GROUP = "iac-s3-import-role"
SERVICES = ["rds", "s3"]


@tags("axis:rejection", "cap:c3", "cap:c4", "concern:data-plane", "concern:deploy", "concern:e2e", "concern:negative-classes", "dp:native", "net:private", "plane:data")
def run(ctx) -> None:
    """A DBInstance deployed with no AssociatedRoles cannot run aws_s3.table_import_from_s3: the
    call raises and no rows land in the table, while a plain query on the same connection
    succeeds."""
    import psycopg

    ec2 = ctx.client("ec2")
    vpcs = ec2.describe_vpcs(Filters=[{"Name": "vpc-id", "Values": [ctx.network().vpc_id]}])["Vpcs"]
    if not vpcs:
        raise AssertionError("no shared network VPC in this account/region to host the test DB instance")
    vpc_id = vpcs[0]["VpcId"]
    deadline = _cleanup_deadline()

    sg_id = _own_ingress_sg(ctx, ec2, vpc_id, 5432, deadline)
    subnet_ids = _private_s3_subnets(ctx, ec2, deadline)

    bucket_name = _xname(ctx, "noimport-bkt")
    db_id = _xname(ctx, "noimport-db")
    master_password = _db_password(ctx)
    master_username = "dbadmin"

    template = json.dumps(
        {
            "Resources": {
                "DBSubnetGroup": {
                    "Type": "AWS::RDS::DBSubnetGroup",
                    "Properties": {
                        "DBSubnetGroupDescription": "sim2real s3import-negative test subnet group",
                        "SubnetIds": subnet_ids,
                    },
                },
                "DBInstance": {
                    "Type": "AWS::RDS::DBInstance",
                    "DeletionPolicy": "Delete",
                    "Properties": {
                        "DBInstanceIdentifier": db_id,
                        "Engine": "postgres",
                        "DBInstanceClass": "db.t3.micro",
                        "AllocatedStorage": "20",
                        "MasterUsername": master_username,
                        "MasterUserPassword": master_password,
                        "PubliclyAccessible": False,
                        "BackupRetentionPeriod": 0,
                        "DBSubnetGroupName": {"Ref": "DBSubnetGroup"},
                        "VPCSecurityGroups": [sg_id],
                    },
                },
            }
        }
    )

    _deploy_cfn(ctx, template, deadline=deadline, timeout_s=1800.0)
    rds = ctx.client("rds")

    inst = rds.describe_db_instances(DBInstanceIdentifier=db_id)["DBInstances"][0]
    assert inst.get("AssociatedRoles", []) == [], "expected no AssociatedRoles on this DBInstance"
    endpoint = inst["Endpoint"]

    s3 = ctx.client("s3")
    create_bucket_kwargs: dict[str, Any] = {"Bucket": bucket_name}
    if ctx.region != "us-east-1":
        create_bucket_kwargs["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create_bucket_kwargs)
    s3.put_bucket_tagging(Bucket=bucket_name, Tagging={"TagSet": _xsvc_tags_kv()})

    def _cleanup_bucket():
        _empty_bucket(ctx, bucket_name)
        s3.delete_bucket(Bucket=bucket_name)

    ctx.on_cleanup(_cleanup_bucket)
    csv_key = "data/import.csv"
    s3.put_object(Bucket=bucket_name, Key=csv_key, Body=b"1,hello\n2,world\n")

    def _connect():
        endpoint_address_dial, endpoint_port_dial = ctx.endpoint_host(endpoint["Address"], int(endpoint["Port"]))
        return psycopg.connect(
            host=endpoint_address_dial,
            port=endpoint_port_dial,
            dbname="postgres",
            user=master_username,
            password=master_password,
            connect_timeout=10,
            sslmode="require",
            cursor_factory=psycopg.ClientCursor,
        )

    conn = _poll_until(
        lambda: _try_connect(_connect),
        lambda c: c is not None,
        timeout_s=180.0,
        interval_s=10.0,
        description=f"native PostgreSQL connection to {db_id}",
    )
    ctx.on_cleanup(conn.close)
    conn.autocommit = True
    cur = conn.cursor()
    cur.execute("CREATE EXTENSION IF NOT EXISTS aws_s3 CASCADE;")
    cur.execute("CREATE TABLE import_target (id integer, val text);")

    import_failed = False
    try:
        cur.execute(
            "SELECT aws_s3.table_import_from_s3(%s, %s, %s, %s, %s, %s);",
            ("import_target", "", "FORMAT csv", bucket_name, csv_key, ctx.region),
        )
    except psycopg.Error:
        import_failed = True
    assert import_failed, (
        "expected aws_s3.table_import_from_s3 to fail with no s3Import role associated"
    )

    cur.execute("SELECT count(*) FROM import_target;")
    (row_count,) = cur.fetchone()
    assert row_count == 0, f"no rows should have been imported without a role, got {row_count}"

    # Positive control on the SAME connection: the DB itself is healthy and reachable — the
    # failure above is specific to the missing S3Import role, not a broken/unreachable instance.
    cur.execute("SELECT 1;")
    (one,) = cur.fetchone()
    assert one == 1, "positive control query failed on the same connection"


_XSVC_PREFIX = "sim2real-xsvc-"
_MANAGED_TAG_KEY = "sim2real:managed"


def _try_connect(connect_fn):
    try:
        return connect_fn()
    except Exception:
        return None


def _poll_until(
    probe, predicate, *, timeout_s=60.0, interval_s=1.0, description="condition"
):
    """Poll probe() until predicate(result) is truthy; return the final result (raises on timeout)."""
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if predicate(last):
            return last
        time.sleep(interval_s)
    raise AssertionError(
        f"{description} not met within {timeout_s}s. Last result: {last!r}"
    )


def _xsvc_resource_tags() -> dict[str, str]:
    return {_MANAGED_TAG_KEY: "true", "sim2real:prefix": _XSVC_PREFIX.rstrip("-")}


def _xsvc_tags_kv() -> list[dict[str, str]]:
    return [{"Key": k, "Value": v} for k, v in _xsvc_resource_tags().items()]


def _xname(ctx: Any, kind: str) -> str:
    """A unique, prefix-tagged resource name: sim2real-xsvc-<kind>-<uuid>."""
    return ctx.unique_name(f"{_XSVC_PREFIX}{kind}-")


def _db_password(ctx: Any) -> str:
    suffix = ctx.unique_name("pw").rsplit("-", 1)[-1]
    return f"Sim2Real1{suffix}Aa"


def _empty_bucket(ctx, bucket_name: str) -> None:
    """Delete all objects (best-effort) so the bucket itself can be deleted."""
    s3 = ctx.client("s3")
    paginator = s3.get_paginator("list_objects_v2")
    for page in paginator.paginate(Bucket=bucket_name):
        keys = [{"Key": o["Key"]} for o in page.get("Contents", [])]
        if keys:
            failed = s3.delete_objects(Bucket=bucket_name, Delete={"Objects": keys}).get("Errors")
            if failed:
                raise RuntimeError(f"DeleteObjects left {len(failed)} object(s): {failed[:3]}")


def _delete_stack_and_wait(ctx, stack_name: str, deadline) -> None:
    """Delete a CFN stack and wait for DELETE_COMPLETE to the shared cleanup deadline."""
    cfn = ctx.client("cloudformation")
    cfn.delete_stack(StackName=stack_name)

    def _status():
        try:
            return cfn.describe_stacks(StackName=stack_name)["Stacks"][0]["StackStatus"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in ("StackNotFoundException", "ValidationError") or (
                exc.response["Error"]["Code"] == "ValidationError"
                and "does not exist" not in exc.response["Error"]["Message"]
            ):
                raise
            return 'GONE'

    status = _poll_until(
        _status,
        lambda s: s in {"DELETE_COMPLETE", "GONE", "DELETE_FAILED"},
        timeout_s=max(0.0, deadline() - time.monotonic()),
        interval_s=2.0,
        description=f"delete stack {stack_name}",
    )
    if status == "DELETE_FAILED":
        raise RuntimeError(f"stack {stack_name} ended in DELETE_FAILED")


def _deploy_cfn(
    ctx,
    template,
    *,
    deadline,
    stack_name=None,
    parameters=None,
    capabilities=None,
    timeout_s=300.0,
) -> dict[str, Any]:
    """Deploy a CloudFormation stack (template body str or Path); wait for CREATE_COMPLETE;
    register delete-stack-and-wait teardown. Returns {stack_name,stack_id,outputs:{k:v}}."""
    ctx.verify_account_safety()
    cfn = ctx.client("cloudformation")
    name = stack_name or _xname(ctx, "stk")
    template_body = template.read_text() if isinstance(template, Path) else template
    kwargs: dict[str, Any] = {
        "StackName": name,
        "TemplateBody": template_body,
        "Tags": _xsvc_tags_kv(),
        "Capabilities": capabilities or ["CAPABILITY_IAM", "CAPABILITY_NAMED_IAM"],
    }
    if parameters:
        kwargs["Parameters"] = [
            {"ParameterKey": k, "ParameterValue": v} for k, v in parameters.items()
        ]
    stack_id = cfn.create_stack(**kwargs)["StackId"]
    ctx.on_cleanup(lambda: _delete_stack_and_wait(ctx, name, deadline))
    _poll_until(
        lambda: cfn.describe_stacks(StackName=name)["Stacks"][0]["StackStatus"],
        lambda s: (
            s
            in {
                "CREATE_COMPLETE",
                "CREATE_FAILED",
                "ROLLBACK_COMPLETE",
                "ROLLBACK_FAILED",
            }
        ),
        timeout_s=timeout_s,
        interval_s=5.0,
        description=f"CFN stack {name}",
    )
    stack = cfn.describe_stacks(StackName=name)["Stacks"][0]
    if stack["StackStatus"] != "CREATE_COMPLETE":
        raise AssertionError(f"Stack {name} ended in {stack['StackStatus']}")
    outputs = {o["OutputKey"]: o["OutputValue"] for o in stack.get("Outputs", [])}
    return {"stack_name": name, "stack_id": stack_id, "outputs": outputs}


def _own_ingress_sg(ctx, ec2, vpc_id, port, deadline):
    """A security group of this check's own in the shared VPC admitting only the in-VPC runner on
    ``port``; the baseline's ``default`` group is never changed."""
    name = ctx.unique_name("sim2real-rds-s3-sg-")
    sg_id = ec2.create_security_group(
        GroupName=name,
        Description="sim2real rds s3 check",
        VpcId=vpc_id,
        TagSpecifications=[
            {"ResourceType": "security-group", "Tags": [{"Key": "Name", "Value": name}]}
        ],
    )["GroupId"]
    # A deleted DB's network interfaces still hold the group for a while.
    ctx.on_cleanup(lambda: _retry_busy(
        lambda: ec2.delete_security_group(GroupId=sg_id),
        ("DependencyViolation",), ("InvalidGroup.NotFound",), deadline,
    ))
    ec2.authorize_security_group_ingress(GroupId=sg_id, IpPermissions=[ctx.private_ingress(port)])
    return sg_id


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
            code = exc.response["Error"].get("Code")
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
