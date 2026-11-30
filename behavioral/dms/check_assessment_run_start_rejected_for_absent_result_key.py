"""assessment-run-start-rejected-for-absent-result-key."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'assessment-run-start-rejected-for-absent-result-key'
GROUP = 'assessment-run-refusals'
SERVICES = ['dms', 'ec2', 'iam', 'kms', 's3']

# Waits the replication instance and the task need, in seconds.
_INSTANCE_UP_BUDGET_S = 1200
_INSTANCE_GONE_BUDGET_S = 900
_TASK_READY_BUDGET_S = 300

_VPC_ROLE = 'dms-vpc-role'  # DMS requires this exact role name to manage its network interfaces.
_VPC_ROLE_POLICY = "AmazonDMSVPCManagementRole"
_TRUST = json.dumps({
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Principal": {"Service": "dms.amazonaws.com"},
                   "Action": "sts:AssumeRole"}],
})
# A key id in the documented example form that no account holds.
_ABSENT_KEY_ID = '0000aaaa-11bb-22cc-33dd-444444eeeeee'
_TABLE_DEF = {
    "TableCount": "1",
    "Tables": [{
        "TableName": "parts", "TablePath": "inventory/parts/", "TableOwner": "inventory",
        "TableColumns": [
            {"ColumnName": "sku", "ColumnType": "STRING", "ColumnNullable": "false",
             "ColumnIsPk": "true", "ColumnLength": "16"},
            {"ColumnName": "qty", "ColumnType": "INT4"},
        ],
        "TableColumnsTotal": "2",
    }],
}
_MAPPINGS = {"rules": [{
    "rule-type": "selection", "rule-id": "1", "rule-name": "all-parts",
    "object-locator": {"schema-name": "inventory", "table-name": "parts"},
    "rule-action": "include",
}]}


def _vpc_role_policy_document(ctx) -> str:
    """The statements of the AWS-managed AmazonDMSVPCManagementRole policy, as an inline policy."""
    return json.dumps({
        "Version": "2012-10-17",
        "Statement": [
            {
                "Sid": "Statement1",
                "Effect": "Allow",
                "Action": [
                    "ec2:CreateNetworkInterface",
                    "ec2:DeleteNetworkInterface",
                    "ec2:DescribeAvailabilityZones",
                    "ec2:DescribeDhcpOptions",
                    "ec2:DescribeInternetGateways",
                    "ec2:DescribeNetworkInterfaces",
                    "ec2:DescribeSecurityGroups",
                    "ec2:DescribeSubnets",
                    "ec2:DescribeVpcs",
                    "ec2:ModifyNetworkInterfaceAttribute"
                ],
                "Resource": "*"
            }
        ]
    })


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; an unexpected success fails the check."""
    try:
        got = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the request was expected to be refused, but it succeeded: {got!r}")


def _teardown(undo, *gone_codes: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes count as done."""
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise
    return run_undo


def _retry_busy(fn, budget_s: float, *busy: str) -> None:
    """Call ``fn`` until it succeeds, retrying with backoff while a dependency is released."""
    deadline = time.monotonic() + budget_s
    delay = 2.0
    for _ in range(10):
        try:
            fn()
            return
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in busy or time.monotonic() > deadline:
                raise
        time.sleep(delay)
        delay = min(delay * 2, 60.0)
    fn()


def _poll(read, done, budget_s: float, what: str, every_s: float = 2.0):
    """Return ``read()`` once ``done`` holds for it; raise naming the last value at the deadline."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what}: still {value!r} after {budget_s}s")
        time.sleep(every_s)


def _instance_status(dms, arn: str):
    try:
        found = dms.describe_replication_instances(
            Filters=[{"Name": "replication-instance-arn", "Values": [arn]}])["ReplicationInstances"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundFault":
            return None
        raise
    return found[0]["ReplicationInstanceStatus"] if found else None


def _task_status(dms, arn: str):
    try:
        found = dms.describe_replication_tasks(
            Filters=[{"Name": "replication-task-arn", "Values": [arn]}],
            WithoutSettings=True)["ReplicationTasks"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundFault":
            return None
        raise
    return found[0]["Status"] if found else None


def _runs_of(dms, task_arn: str) -> list[dict]:
    """Every assessment run of the task, following the marker; none is an empty list."""
    runs: list[dict] = []
    marker = None
    while True:
        kwargs = {"Filters": [{"Name": "replication-task-arn", "Values": [task_arn]}]}
        if marker:
            kwargs["Marker"] = marker
        try:
            page = dms.describe_replication_task_assessment_runs(**kwargs)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundFault":
                return runs
            raise
        runs += page["ReplicationTaskAssessmentRuns"]
        marker = page.get("Marker")
        if not marker:
            return runs


def _empty_and_delete_bucket(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        keys = [{"Key": o["Key"]} for o in page.get("Contents", [])]
        if keys:
            s3.delete_objects(Bucket=bucket, Delete={"Objects": keys})
    s3.delete_bucket(Bucket=bucket)


def _delete_vpce(ec2, vpce_id: str) -> None:
    bad = [u for u in ec2.delete_vpc_endpoints(VpcEndpointIds=[vpce_id]).get("Unsuccessful", [])
           if u.get("Error", {}).get("Code") not in ("InvalidVpcEndpointId.NotFound",
                                                      "InvalidVpcEndpoint.NotFound")]
    if bad:
        raise AssertionError(f"DeleteVpcEndpoints refused: {bad!r}")


def _adopt_or_create_vpc_role(ctx, iam) -> None:
    """DMS reads a fixed-name role; create it when absent and remove it again in cleanup."""
    try:
        iam.get_role(RoleName=_VPC_ROLE)
        return
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchEntity":
            raise
    created = iam.create_role(RoleName=_VPC_ROLE, AssumeRolePolicyDocument=_TRUST,
                              Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["RoleName"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=created), "NoSuchEntity"))
    iam.put_role_policy(RoleName=created, PolicyName=_VPC_ROLE_POLICY,
                        PolicyDocument=_vpc_role_policy_document(ctx))
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=created, PolicyName=_VPC_ROLE_POLICY), "NoSuchEntity"))


def _create_result_key(ctx, kms) -> str:
    """A key of the check's own; its deletion is registered first so it runs after every user."""
    key_arn = kms.create_key(Description="sim2real assessment result key",
                             Tags=[{"TagKey": "sim2real", "TagValue": CHECK}])["KeyMetadata"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: kms.schedule_key_deletion(
        KeyId=key_arn, PendingWindowInDays=7), "NotFoundException"))
    return key_arn


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """An assessment run whose results name an absent KMS key is refused at the result write, while
    the same request naming an existing key the role may use, or no key, gets past that write and is
    refused only for having no applicable assessment.

    Reference: https://docs.aws.amazon.com/dms/latest/userguide/CHAP_Tasks.AssessmentReport.Prerequisites.html
    """
    dms = ctx.client("dms")
    ec2 = ctx.client("ec2")
    iam = ctx.client("iam")
    kms = ctx.client("kms")
    s3 = ctx.client("s3")
    region = ctx.region
    tag = [{"Key": "sim2real", "Value": CHECK}]

    _adopt_or_create_vpc_role(ctx, iam)
    result_key_arn = _create_result_key(ctx, kms)

    bucket = ctx.unique_name("sim2real-dmsasmt-")
    s3.create_bucket(Bucket=bucket, CreateBucketConfiguration={"LocationConstraint": region})
    ctx.on_cleanup(_teardown(lambda: _empty_and_delete_bucket(s3, bucket), "NoSuchBucket"))
    s3.put_object(Bucket=bucket, Key="source/inventory/parts/LOAD001.csv", Body=b"A-100,4\nB-200,9\n")

    role = ctx.unique_name("sim2real-dmsasmt-role-")
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=_TRUST,
                               Tags=tag)["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    iam.put_role_policy(RoleName=role, PolicyName="bucket-access", PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow",
             "Action": ["s3:GetObject", "s3:PutObject", "s3:DeleteObject", "s3:PutObjectTagging"],
             "Resource": f"arn:aws:s3:::{bucket}/*"},
            {"Effect": "Allow", "Action": ["s3:ListBucket", "s3:GetBucketLocation"],
             "Resource": f"arn:aws:s3:::{bucket}"},
            # Any key of the account, so a refused key is refused for its absence, not for policy.
            {"Effect": "Allow", "Action": ["kms:GenerateDataKey", "kms:Encrypt", "kms:Decrypt"],
             "Resource": f"arn:aws:kms:{region}:{ctx.account}:key/*"},
        ],
    }))
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(
        RoleName=role, PolicyName="bucket-access"), "NoSuchEntity"))

    # A private network of the check's own: two zones, and S3 reached through a gateway endpoint.
    vpc_id = ec2.create_vpc(CidrBlock="10.64.0.0/16", TagSpecifications=[
        {"ResourceType": "vpc", "Tags": tag + [{"Key": "Name", "Value": bucket}]}])["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_vpc(VpcId=vpc_id), "InvalidVpcID.NotFound"))
    zones = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]},
                 {"Name": "opt-in-status", "Values": ["opt-in-not-required"]}])["AvailabilityZones"])
    assert len(zones) >= 2, f"the region offers zones {zones!r}; a subnet group needs two"
    subnets = []
    for i, zone in enumerate(zones[:2]):
        sn = ec2.create_subnet(VpcId=vpc_id, CidrBlock=f"10.64.{i}.0/24", AvailabilityZone=zone,
                               TagSpecifications=[{"ResourceType": "subnet", "Tags": tag}])
        sid = sn["Subnet"]["SubnetId"]
        # Interfaces DMS placed here are released after the instance is gone.
        ctx.on_cleanup(lambda s=sid: _retry_busy(
            _teardown(lambda: ec2.delete_subnet(SubnetId=s), "InvalidSubnetID.NotFound"),
            300, "DependencyViolation"))
        subnets.append(sid)
    main_rt = ec2.describe_route_tables(Filters=[
        {"Name": "vpc-id", "Values": [vpc_id]},
        {"Name": "association.main", "Values": ["true"]}])["RouteTables"][0]["RouteTableId"]
    vpce = ec2.create_vpc_endpoint(
        VpcId=vpc_id, ServiceName=f"com.amazonaws.{region}.s3", VpcEndpointType="Gateway",
        RouteTableIds=[main_rt],
        TagSpecifications=[{"ResourceType": "vpc-endpoint", "Tags": tag}])["VpcEndpoint"]["VpcEndpointId"]
    ctx.on_cleanup(lambda: _delete_vpce(ec2, vpce))

    group = ctx.unique_name("sim2real-dmsasmt-sng-")
    # A just-created dms-vpc-role is refused until IAM has propagated it.
    deadline = time.monotonic() + 120
    delay = 2.0
    for _ in range(10):
        try:
            dms.create_replication_subnet_group(
                ReplicationSubnetGroupIdentifier=group, SubnetIds=subnets,
                ReplicationSubnetGroupDescription="sim2real assessment run refusals", Tags=tag)
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedFault" or time.monotonic() > deadline:
                raise
            time.sleep(delay)
            delay = min(delay * 2, 30.0)
    ctx.on_cleanup(lambda: _retry_busy(_teardown(
        lambda: dms.delete_replication_subnet_group(ReplicationSubnetGroupIdentifier=group),
        "ResourceNotFoundFault"), 300, "InvalidResourceStateFault"))

    instance_arn = dms.create_replication_instance(
        ReplicationInstanceIdentifier=ctx.unique_name("sim2real-dmsasmt-ri-"),
        ReplicationInstanceClass="dms.t3.small", AllocatedStorage=5, MultiAZ=False,
        PubliclyAccessible=False, ReplicationSubnetGroupIdentifier=group, Tags=tag,
    )["ReplicationInstance"]["ReplicationInstanceArn"]

    def _drop_instance(arn=instance_arn):
        _retry_busy(_teardown(lambda: dms.delete_replication_instance(ReplicationInstanceArn=arn),
                              "ResourceNotFoundFault"), 300, "InvalidResourceStateFault")
        _poll(lambda: _instance_status(dms, arn), lambda s: s is None, _INSTANCE_GONE_BUDGET_S,
              "replication instance delete", every_s=2.0)
    ctx.on_cleanup(_drop_instance)
    _poll(lambda: _instance_status(dms, instance_arn), lambda s: s == "available",
          _INSTANCE_UP_BUDGET_S, "replication instance create", every_s=2.0)

    s3_settings = {"ServiceAccessRoleArn": role_arn, "BucketName": bucket}
    source_arn = dms.create_endpoint(
        EndpointIdentifier=ctx.unique_name("sim2real-dmsasmt-src-"), EndpointType="source",
        EngineName="s3", Tags=tag,
        S3Settings={**s3_settings, "BucketFolder": "source",
                    "ExternalTableDefinition": json.dumps(_TABLE_DEF)},
    )["Endpoint"]["EndpointArn"]
    ctx.on_cleanup(_teardown(lambda: dms.delete_endpoint(EndpointArn=source_arn),
                             "ResourceNotFoundFault"))
    target_arn = dms.create_endpoint(
        EndpointIdentifier=ctx.unique_name("sim2real-dmsasmt-tgt-"), EndpointType="target",
        EngineName="s3", Tags=tag, S3Settings={**s3_settings, "BucketFolder": "target"},
    )["Endpoint"]["EndpointArn"]
    ctx.on_cleanup(_teardown(lambda: dms.delete_endpoint(EndpointArn=target_arn),
                             "ResourceNotFoundFault"))

    task_arn = dms.create_replication_task(
        ReplicationTaskIdentifier=ctx.unique_name("sim2real-dmsasmt-task-"),
        SourceEndpointArn=source_arn, TargetEndpointArn=target_arn,
        ReplicationInstanceArn=instance_arn, MigrationType="full-load",
        TableMappings=json.dumps(_MAPPINGS), Tags=tag,
    )["ReplicationTask"]["ReplicationTaskArn"]

    def _drop_task(arn=task_arn):
        _teardown(lambda: dms.delete_replication_task(ReplicationTaskArn=arn),
                  "ResourceNotFoundFault")()
        _poll(lambda: _task_status(dms, arn), lambda s: s is None, _TASK_READY_BUDGET_S,
              "replication task delete")
    ctx.on_cleanup(_drop_task)
    _poll(lambda: _task_status(dms, task_arn), lambda s: s == "ready", _TASK_READY_BUDGET_S,
          "replication task create")

    run_name = ctx.unique_name("sim2real-dmsasmt-run-")
    request = {"ReplicationTaskArn": task_arn, "ServiceAccessRoleArn": role_arn,
               "ResultLocationBucket": bucket, "ResultLocationFolder": "assessments",
               "AssessmentRunName": run_name}
    absent_key = f"arn:aws:kms:{region}:{ctx.account}:key/{_ABSENT_KEY_ID}"

    # 1. With an absent result key, DMS refuses at its probe write of the results, naming the role
    # and the bucket around a fixed sentence.
    code, message = _refusal(lambda: dms.start_replication_task_assessment_run(
        **request, ResultEncryptionMode="SSE_KMS", ResultKmsKeyArn=absent_key))
    assert code == "S3AccessDeniedFault", (
        f"an assessment run naming an absent result key was refused with {code!r}: {message!r}")
    assert message.startswith("Role '") and message.endswith(
        f"' does not have permission to call PutObject on bucket '{bucket}'"), (
        f"the absent-key refusal does not name the PutObject denial on the bucket: {message!r}")
    assert role_arn in message, f"the absent-key refusal does not name the check's role: {message!r}"

    # 2. The identical request naming an existing key the role may use gets past the result write:
    # it is refused only because no individual assessment applies to an S3-to-S3 task.
    # 3. So is the same request with S3-managed encryption and no key at all.
    for label, mode in (("an existing result key",
                         {"ResultEncryptionMode": "SSE_KMS", "ResultKmsKeyArn": result_key_arn}),
                        ("S3-managed encryption", {"ResultEncryptionMode": "SSE_S3"})):
        code, message = _refusal(
            lambda mode=mode: dms.start_replication_task_assessment_run(**request, **mode))
        assert code == "InvalidParameterValueException", (
            f"the request with {label} was refused with {code!r}: {message!r}")
        assert message.startswith(
            "No individual premigration assessments found for the replication task with ARN "
        ) and message.endswith(f" {task_arn}."), (
            f"the request with {label} was not refused for having no assessment: {message!r}")

    # 4. No refused request recorded a run for the task.
    runs = _runs_of(dms, task_arn)
    assert runs == [], f"the refused requests left {len(runs)} assessment run(s): {runs!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
