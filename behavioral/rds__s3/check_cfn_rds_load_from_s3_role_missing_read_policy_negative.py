"""cfn-rds-load-from-s3-role-missing-read-policy-negative."""
from __future__ import annotations

import ipaddress
import json
import secrets
import time
from pathlib import Path
from typing import Any

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "cfn-rds-load-from-s3-role-missing-read-policy-negative"
GROUP = "overly-permissive"
SERVICES = ["rds", "s3"]

_TEMPLATE = """
AWSTemplateFormatVersion: "2010-09-09"
Description: Private RDS PostgreSQL instance + S3 bucket for native aws_s3 round trips.
Parameters:
  BucketName:
    Type: String
  DbInstanceIdentifier:
    Type: String
  DbMasterPassword:
    Type: String
    NoEcho: true
  VpcId:
    Type: AWS::EC2::VPC::Id
  SubnetIds:
    Type: List<AWS::EC2::Subnet::Id>
Resources:
  DbSubnetGroup:
    Type: AWS::RDS::DBSubnetGroup
    Properties:
      DBSubnetGroupDescription: This check's private S3-routed subnets
      SubnetIds: !Ref SubnetIds
  ImportBucket:
    Type: AWS::S3::Bucket
    Properties:
      BucketName: !Ref BucketName
  DbAccessSg:
    Type: AWS::EC2::SecurityGroup
    Properties:
      GroupDescription: Allow inbound PostgreSQL for this ephemeral behavioral check
      VpcId: !Ref VpcId
      SecurityGroupIngress:
{ingress}
  DbInstance:
    Type: AWS::RDS::DBInstance
    DeletionPolicy: Delete
    Properties:
      DBInstanceIdentifier: !Ref DbInstanceIdentifier
      Engine: postgres
      DBInstanceClass: db.t3.micro
      AllocatedStorage: "20"
      MasterUsername: postgres
      MasterUserPassword: !Ref DbMasterPassword
      DBName: testdb
      PubliclyAccessible: false
      DBSubnetGroupName: !Ref DbSubnetGroup
      VPCSecurityGroups:
        - !Ref DbAccessSg
Outputs:
  BucketName:
    Value: !Ref ImportBucket
  DbInstanceId:
    Value: !Ref DbInstance
  Endpoint:
    Value: !GetAtt DbInstance.Endpoint.Address
  Port:
    Value: !GetAtt DbInstance.Endpoint.Port
"""

_CSV_BODY = "1,alpha\n2,beta\n3,gamma\n"


@tags("axis:rejection", "cap:c3", "cap:c4", "cap:c7", "concern:data-plane", "concern:deploy", "concern:e2e", "concern:negative-classes", "dp:native", "net:private", "plane:data")
def run(ctx) -> None:
    """RDS for PostgreSQL's aws_s3.table_import_from_s3 native LOAD-FROM-S3 fails to read the
    object (and imports nothing) when the associated IAM role lacks s3:GetObject, and the same
    import against the same bucket/table succeeds once the role is swapped for one that has it."""
    import psycopg

    rds = ctx.client("rds")
    s3 = ctx.client("s3")
    iam = ctx.client("iam")
    deadline = _cleanup_deadline()

    bucket_name = _xname(ctx, "s3import-bkt")
    db_id = _xname(ctx, "s3import-db")
    password = "Sim2Real" + secrets.token_hex(8)

    # Two candidate s3Import roles: one can list the bucket but not read objects, one can do both.
    bad_role_arn = _create_import_role(ctx, iam, bucket_name, ["s3:ListBucket"])
    good_role_arn = _create_import_role(ctx, iam, bucket_name, ["s3:GetObject", "s3:ListBucket"])
    subnet_ids = _private_s3_subnets(ctx, ctx.client("ec2"), deadline)

    rule = ctx.private_ingress(5432)
    ingress = "\n".join(
        f"        - IpProtocol: tcp\n          FromPort: 5432\n          ToPort: 5432\n          SourceSecurityGroupId: {pair['GroupId']}"
        for pair in rule["UserIdGroupPairs"]
    )
    deployed = _deploy_cfn(
        ctx,
        _TEMPLATE.replace("{ingress}", ingress),
        parameters={
            "BucketName": bucket_name,
            "DbInstanceIdentifier": db_id,
            "DbMasterPassword": password,
            "VpcId": ctx.network().vpc_id,
            "SubnetIds": ",".join(subnet_ids),
        },
        timeout_s=1800,
    )

    key = "import.csv"
    s3.put_object(Bucket=bucket_name, Key=key, Body=_CSV_BODY.encode())
    ctx.on_cleanup(lambda: _empty_bucket(s3, bucket_name))

    _wait_db_instance_available(rds, db_id)
    outputs = ctx.client("cloudformation").describe_stacks(StackName=deployed["stack_name"])["Stacks"][0]
    endpoint = {o["OutputKey"]: o["OutputValue"] for o in outputs.get("Outputs", [])}
    host, port = ctx.endpoint_host(endpoint["Endpoint"], int(endpoint["Port"]))

    conn = _connect_with_retry(psycopg, host, port, password, timeout_s=180)
    try:
        conn.autocommit = True
        cur = conn.cursor()
        cur.execute("CREATE EXTENSION IF NOT EXISTS aws_s3 CASCADE")
        cur.execute("CREATE TABLE import_test (a int, b text)")

        # 1. Break exactly one thing: associate the role that can list but not read the object.
        _add_role_and_wait(rds, db_id, bad_role_arn)
        ctx.on_cleanup(lambda: _remove_role_quiet(rds, db_id, bad_role_arn))
        raised = _import_csv_past_role_propagation(conn, cur, bucket_name, key, ctx.region)
        assert raised is not None, "table_import_from_s3 unexpectedly succeeded without s3:GetObject"
        assert "denied" in str(raised).lower() or "accessdenied" in str(raised).lower(), (
            f"expected an S3 AccessDenied-style error, got: {raised!r}"
        )
        cur.execute("SELECT count(*) FROM import_test")
        assert cur.fetchone()[0] == 0, "rows were imported despite the role lacking s3:GetObject"
        _remove_role_and_wait(rds, db_id, bad_role_arn)

        # 2. Positive control in the same file, same table/bucket: the correctly-permissioned
        # role succeeds.
        _add_role_and_wait(rds, db_id, good_role_arn)
        ctx.on_cleanup(lambda: _remove_role_quiet(rds, db_id, good_role_arn))
        raised = _import_csv_past_role_propagation(conn, cur, bucket_name, key, ctx.region)
        assert raised is None, f"properly-permissioned role failed to import the CSV rows: {raised!r}"
        cur.execute("SELECT count(*) FROM import_test")
        assert cur.fetchone()[0] == 3, "properly-permissioned role failed to import the CSV rows"
    finally:
        conn.close()


_XSVC_PREFIX = "sim2real-xsvc-"
_MANAGED_TAG_KEY = "sim2real:managed"


def _poll_until(probe, predicate, *, timeout_s=60.0, interval_s=1.0, description="condition"):
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if predicate(last):
            return last
        time.sleep(interval_s)
    raise AssertionError(f"{description} not met within {timeout_s}s. Last result: {last!r}")


def _xsvc_resource_tags() -> dict[str, str]:
    return {_MANAGED_TAG_KEY: "true", "sim2real:prefix": _XSVC_PREFIX.rstrip("-")}


def _xsvc_tags_kv() -> list[dict[str, str]]:
    return [{"Key": k, "Value": v} for k, v in _xsvc_resource_tags().items()]


def _xname(ctx: Any, kind: str) -> str:
    return ctx.unique_name(f"{_XSVC_PREFIX}{kind}-")


def _delete_stack_and_wait(ctx, stack_name: str) -> None:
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

    _poll_until(
        _status,
        lambda s: s in {"DELETE_COMPLETE", "GONE"},
        timeout_s=1500,
        interval_s=15.0,
        description=f"delete stack {stack_name}",
    )


def _deploy_cfn(ctx, template, *, stack_name=None, parameters=None, capabilities=None, timeout_s=300.0) -> dict[str, Any]:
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
        kwargs["Parameters"] = [{"ParameterKey": k, "ParameterValue": v} for k, v in parameters.items()]
    stack_id = cfn.create_stack(**kwargs)["StackId"]
    ctx.on_cleanup(lambda: _delete_stack_and_wait(ctx, name))
    _poll_until(
        lambda: cfn.describe_stacks(StackName=name)["Stacks"][0]["StackStatus"],
        lambda s: s in {"CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED"},
        timeout_s=timeout_s,
        interval_s=5.0,
        description=f"CFN stack {name}",
    )
    stack = cfn.describe_stacks(StackName=name)["Stacks"][0]
    if stack["StackStatus"] != "CREATE_COMPLETE":
        raise AssertionError(f"Stack {name} ended in {stack['StackStatus']}")
    outputs = {o["OutputKey"]: o["OutputValue"] for o in stack.get("Outputs", [])}
    return {"stack_name": name, "stack_id": stack_id, "outputs": outputs}


def _create_import_role(ctx, iam, bucket_name: str, actions: list[str]) -> str:
    """An RDS-assumable role allowed *actions* on the bucket and its objects; returns IAM's Arn."""
    role_name = ctx.unique_name("sim2real-rds-s3import-role-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Principal": {"Service": "rds.amazonaws.com"}, "Action": "sts:AssumeRole"}
        ],
    }
    role_arn = iam.create_role(RoleName=role_name, AssumeRolePolicyDocument=json.dumps(trust))["Role"]["Arn"]
    ctx.on_cleanup(lambda: _delete_role(iam, role_name))
    policy = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Action": actions,
                "Resource": [f"arn:aws:s3:::{bucket_name}", f"arn:aws:s3:::{bucket_name}/*"],
            }
        ],
    }
    iam.put_role_policy(RoleName=role_name, PolicyName="s3-import", PolicyDocument=json.dumps(policy))
    return role_arn


def _delete_role(iam, role_name: str) -> None:
    try:
        for pol in iam.list_role_policies(RoleName=role_name).get("PolicyNames", []):
            iam.delete_role_policy(RoleName=role_name, PolicyName=pol)
        iam.delete_role(RoleName=role_name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchEntity":
            raise


def _wait_db_instance_available(rds, db_id: str, timeout_s: float = 1800.0) -> dict[str, Any]:
    def _probe():
        return rds.describe_db_instances(DBInstanceIdentifier=db_id)["DBInstances"][0]

    return _poll_until(
        _probe,
        lambda inst: inst["DBInstanceStatus"] == "available",
        timeout_s=timeout_s,
        interval_s=15.0,
        description=f"DB instance {db_id} available",
    )


def _add_role_and_wait(rds, db_id: str, role_arn: str, timeout_s: float = 600.0) -> None:
    rds.add_role_to_db_instance(DBInstanceIdentifier=db_id, FeatureName="s3Import", RoleArn=role_arn)

    def _probe():
        return rds.describe_db_instances(DBInstanceIdentifier=db_id)["DBInstances"][0]

    def _ready(inst: dict[str, Any]) -> bool:
        roles = inst.get("AssociatedRoles", [])
        return any(r["RoleArn"] == role_arn and r.get("Status") == "ACTIVE" for r in roles)

    _poll_until(_probe, _ready, timeout_s=timeout_s, interval_s=10.0, description=f"role {role_arn} ACTIVE on {db_id}")


def _remove_role_and_wait(rds, db_id: str, role_arn: str, timeout_s: float = 600.0) -> None:
    rds.remove_role_from_db_instance(DBInstanceIdentifier=db_id, FeatureName="s3Import", RoleArn=role_arn)

    def _probe():
        return rds.describe_db_instances(DBInstanceIdentifier=db_id)["DBInstances"][0]

    def _gone(inst: dict[str, Any]) -> bool:
        roles = inst.get("AssociatedRoles", [])
        return not any(r["RoleArn"] == role_arn for r in roles)

    _poll_until(_probe, _gone, timeout_s=timeout_s, interval_s=10.0, description=f"role {role_arn} removed from {db_id}")


def _remove_role_quiet(rds, db_id: str, role_arn: str, timeout_s: float = 600.0) -> None:
    # The instance refuses role changes while another role change is in flight; retry that refusal.
    deadline = time.monotonic() + timeout_s
    while True:
        try:
            rds.remove_role_from_db_instance(DBInstanceIdentifier=db_id, FeatureName="s3Import", RoleArn=role_arn)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code in ("DBInstanceNotFound", "DBInstanceRoleNotFound"):
                return
            if code != "InvalidDBInstanceState" or time.monotonic() >= deadline:
                raise
        time.sleep(2.0)


_ROLE_PROPAGATION_LAG = "credentials stored with the database instance"


def _import_csv_past_role_propagation(conn, cur, bucket_name: str, key: str, region: str, timeout_s: float = 240.0):
    """RDS reports an s3Import role association ACTIVE before the running Postgres engine can
    actually fetch its credentials -- retry only that specific transient error, bounded, so it is
    never mistaken for (or masks) a genuine S3 permission denial. Returns the terminal exception,
    or None on success. A fresh role association can also surface as a real S3-side "403
    Permission denied" while the just-attached policy is still propagating through IAM --
    that shape is retried too, but (unlike the RDS-side message) it IS a legitimate terminal
    state, so on timeout it is returned to the caller rather than raised: a bad role must still
    end in a real, gradeable denial."""
    deadline = time.monotonic() + timeout_s
    while True:
        try:
            cur.execute(
                "SELECT aws_s3.table_import_from_s3("
                "'import_test', '', '(format csv)', "
                "aws_commons.create_s3_uri(%s, %s, %s))",
                (bucket_name, key, region),
            )
            return None
        except Exception as exc:  # noqa: BLE001 - psycopg raises its own hierarchy, not ClientError
            conn.rollback()
            msg = str(exc)
            is_rds_credential_lag = _ROLE_PROPAGATION_LAG in msg
            is_iam_propagation_shaped = "403" in msg and "permission denied" in msg.lower()
            if not is_rds_credential_lag and not is_iam_propagation_shaped:
                return exc
            if time.monotonic() >= deadline:
                if is_rds_credential_lag:
                    raise AssertionError(
                        f"role association never became usable within {timeout_s}s -- cannot "
                        f"distinguish role-not-ready from a genuine permission denial: {exc!r}"
                    ) from exc
                return exc
            time.sleep(5.0)


def _connect_with_retry(psycopg_module, host: str, port: int, password: str, timeout_s: float = 180.0):
    deadline = time.monotonic() + timeout_s
    last_exc: Exception | None = None
    while time.monotonic() < deadline:
        try:
            return psycopg_module.connect(
                host=host, port=port, dbname="testdb", user="postgres", password=password, connect_timeout=10,
                cursor_factory=psycopg_module.ClientCursor,
            )
        except Exception as exc:  # noqa: BLE001 - retry any connection failure until the deadline
            last_exc = exc
            time.sleep(5.0)
    raise AssertionError(f"could not connect to {host}:{port} within {timeout_s}s: {last_exc!r}")


def _empty_bucket(s3, bucket_name: str) -> None:
    try:
        paginator = s3.get_paginator("list_objects_v2")
        for page in paginator.paginate(Bucket=bucket_name):
            objs = [{"Key": o["Key"]} for o in page.get("Contents", [])]
            if objs:
                failed = s3.delete_objects(Bucket=bucket_name, Delete={"Objects": objs}).get("Errors")
                if failed:
                    raise RuntimeError(f"DeleteObjects left {len(failed)} object(s): {failed[:3]}")
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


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
