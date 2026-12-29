"""create-environment-without-plugins-version-pins-latest-object-version."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-environment-without-plugins-version-pins-latest-object-version"
GROUP = "validation"
SERVICES = ["mwaa"]

_AIRFLOW_VERSION = "2.11.0"
_UNSUPPORTED_VERSION = "2.11.9"
_PLUGINS_KEY = "plugins.zip"
_DAGS_PREFIX = "dags"
# An empty zip archive: the end-of-central-directory record alone, its comment length varied so
# the two uploads differ in content.
_EMPTY_ZIP = b"PK\x05\x06" + b"\x00" * 18
_EMPTY_ZIP_COMMENTED = b"PK\x05\x06" + b"\x00" * 16 + b"\x02\x00" + b"v2"
_TERMINAL_FAILURES = ("CREATE_FAILED", "UPDATE_FAILED", "UNAVAILABLE", "DELETED")
# DeleteEnvironment refuses an environment mid-operation, so the teardown waits these out.
_BUSY = ("CREATING", "UPDATING", "CREATING_SNAPSHOT", "ROLLING_BACK", "MAINTENANCE", "PENDING")


def _refusal(fn) -> tuple[str, str]:
    """Code and message of the error ``fn`` raises; a success raises instead."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the request was expected to be refused, yet it returned {answer!r}")


def _gone_ok(fn, *codes):
    """Run a delete; only the resource's own not-found codes count as already gone."""
    try:
        fn()
    except ClientError as exc:
        if exc.response["Error"]["Code"] not in codes:
            raise


def _environment_present(airflow, name: str) -> bool:
    try:
        airflow.get_environment(Name=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return False
        raise
    return True


def _after_environment(airflow, name: str):
    """Wrap a dependency's teardown so it refuses to run while the environment still exists."""

    def wrap(undo):
        def guarded():
            if _environment_present(airflow, name):
                raise AssertionError(
                    f"environment {name} still exists; its dependency is kept rather than "
                    "pulled from under it"
                )
            undo()

        return guarded

    return wrap


def _deadline(ctx, cap_s: float) -> float:
    left = ctx.time_left()
    left = cap_s if left is None else max(60.0, min(cap_s, left - 120.0))
    return time.monotonic() + left


def _staging_bucket(ctx, later) -> tuple[str, str, str]:
    """A versioned private bucket holding a DAG folder and two versions of a plugins archive."""
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-mwaa-plug-").lower()
    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=bucket)
    else:
        s3.create_bucket(Bucket=bucket, CreateBucketConfiguration={"LocationConstraint": ctx.region})
    ctx.on_cleanup(later(lambda: _gone_ok(lambda: s3.delete_bucket(Bucket=bucket), "NoSuchBucket")))

    def empty_bucket():
        pager = s3.get_paginator("list_object_versions").paginate(Bucket=bucket)
        for page in pager:
            for entry in page.get("Versions", []) + page.get("DeleteMarkers", []):
                s3.delete_object(Bucket=bucket, Key=entry["Key"], VersionId=entry["VersionId"])

    ctx.on_cleanup(later(empty_bucket))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    s3.put_public_access_block(
        Bucket=bucket,
        PublicAccessBlockConfiguration={
            "BlockPublicAcls": True,
            "IgnorePublicAcls": True,
            "BlockPublicPolicy": True,
            "RestrictPublicBuckets": True,
        },
    )
    s3.put_bucket_versioning(Bucket=bucket, VersioningConfiguration={"Status": "Enabled"})
    s3.put_object(Bucket=bucket, Key=f"{_DAGS_PREFIX}/")
    first = s3.put_object(Bucket=bucket, Key=_PLUGINS_KEY, Body=_EMPTY_ZIP)["VersionId"]
    latest = s3.put_object(Bucket=bucket, Key=_PLUGINS_KEY, Body=_EMPTY_ZIP_COMMENTED)["VersionId"]
    for minted in (first, latest):
        assert isinstance(minted, str) and minted and minted != "null", (
            f"a versioned bucket should mint a version id per upload; got {minted!r}"
        )
    assert first != latest, f"two uploads should carry two version ids; both were {first!r}"
    return bucket, first, latest


def _worker_role(ctx, env_name: str, bucket: str, later) -> str:
    """An execution role scoped to this environment's bucket, logs, metrics and queues."""
    iam = ctx.client("iam")
    role_name = ctx.unique_name("sim2real-mwaa-exec-")
    assume = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Action": "sts:AssumeRole",
            "Principal": {"Service": ["airflow-env.amazonaws.com", "airflow.amazonaws.com"]},
        }],
    }
    arn = iam.create_role(
        RoleName=role_name,
        AssumeRolePolicyDocument=json.dumps(assume),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(later(lambda: _gone_ok(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity")))
    partition = arn.split(":")[1]
    acct, region = ctx.account, ctx.region
    grants = [
        ("airflow:PublishMetrics", f"arn:{partition}:airflow:{region}:{acct}:environment/{env_name}"),
        (["s3:GetObject*", "s3:GetBucket*", "s3:List*"],
         [f"arn:{partition}:s3:::{bucket}", f"arn:{partition}:s3:::{bucket}/*"]),
        (["logs:CreateLogStream", "logs:CreateLogGroup", "logs:PutLogEvents", "logs:GetLogEvents",
          "logs:GetLogRecord", "logs:GetLogGroupFields", "logs:GetQueryResults",
          "logs:DescribeLogStreams"],
         f"arn:{partition}:logs:{region}:{acct}:log-group:airflow-{env_name}-*"),
        (["logs:DescribeLogGroups", "s3:GetAccountPublicAccessBlock", "cloudwatch:PutMetricData"], "*"),
        (["sqs:ChangeMessageVisibility", "sqs:DeleteMessage", "sqs:GetQueueAttributes",
          "sqs:GetQueueUrl", "sqs:ReceiveMessage", "sqs:SendMessage"],
         f"arn:{partition}:sqs:{region}:*:airflow-celery-*"),
    ]
    statements = [{"Effect": "Allow", "Action": a, "Resource": r} for a, r in grants]
    # Celery queues are encrypted with an AWS owned key, reached only through SQS.
    statements.append({
        "Effect": "Allow",
        "Action": ["kms:Decrypt", "kms:DescribeKey", "kms:GenerateDataKey*", "kms:Encrypt"],
        "NotResource": f"arn:{partition}:kms:*:{acct}:key/*",
        "Condition": {"StringLike": {"kms:ViaService": [f"sqs.{region}.amazonaws.com"]}},
    })
    policy_name = "environment-access"
    iam.put_role_policy(
        RoleName=role_name,
        PolicyName=policy_name,
        PolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": statements}),
    )
    ctx.on_cleanup(later(lambda: _gone_ok(
        lambda: iam.delete_role_policy(RoleName=role_name, PolicyName=policy_name), "NoSuchEntity"
    )))
    return arn


def _ec2_tags(kind: str, label: str):
    return [{"ResourceType": kind, "Tags": [{"Key": "sim2real", "Value": CHECK},
                                            {"Key": "Name", "Value": label}]}]


def _ec2_delete(ec2, op: str, budget_s: float = 900.0, **ident):
    """Delete an EC2 network piece, waiting out DependencyViolation while service ENIs drain."""
    deadline = time.monotonic() + budget_s
    pause = 2.0
    while True:
        try:
            getattr(ec2, op)(**ident)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code.endswith(".NotFound") or code == "InvalidAssociationID.NotFound":
                return
            if code != "DependencyViolation" or time.monotonic() > deadline:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 30.0)


def _nat_teardown(ec2, nat_id: str):
    _gone_ok(lambda: ec2.delete_nat_gateway(NatGatewayId=nat_id), "NatGatewayNotFound")
    end = time.monotonic() + 600
    state = None
    while time.monotonic() < end:
        found = ec2.describe_nat_gateways(NatGatewayIds=[nat_id])["NatGateways"]
        state = found[0]["State"] if found else "deleted"
        if state in ("deleted", "failed"):
            return
        time.sleep(2)
    raise AssertionError(f"NAT gateway still {state!r} ten minutes after its delete")


def _private_network(ctx, later) -> dict:
    """Two private subnets in distinct zones whose egress runs through one NAT gateway."""
    ec2 = ctx.client("ec2")
    vpc = ec2.create_vpc(
        CidrBlock="10.117.0.0/16", TagSpecifications=_ec2_tags("vpc", "sim2real-mwaa-plug-vpc")
    )["Vpc"]["VpcId"]
    ctx.on_cleanup(later(lambda: _ec2_delete(ec2, "delete_vpc", VpcId=vpc)))
    ec2.modify_vpc_attribute(VpcId=vpc, EnableDnsHostnames={"Value": True})
    zones = sorted(
        z["ZoneName"]
        for z in ec2.describe_availability_zones(
            Filters=[{"Name": "state", "Values": ["available"]},
                     {"Name": "zone-type", "Values": ["availability-zone"]}]
        )["AvailabilityZones"]
    )
    assert len(zones) >= 2, f"an environment needs two zones; the region offers {zones!r}"

    gateway = ec2.create_internet_gateway(
        TagSpecifications=_ec2_tags("internet-gateway", "sim2real-mwaa-plug-igw")
    )["InternetGateway"]["InternetGatewayId"]
    ctx.on_cleanup(later(lambda: _ec2_delete(ec2, "delete_internet_gateway", InternetGatewayId=gateway)))
    ec2.attach_internet_gateway(InternetGatewayId=gateway, VpcId=vpc)
    ctx.on_cleanup(later(lambda: _ec2_delete(
        ec2, "detach_internet_gateway", InternetGatewayId=gateway, VpcId=vpc
    )))

    edge = ec2.create_subnet(
        VpcId=vpc, CidrBlock="10.117.100.0/24", AvailabilityZone=zones[0],
        TagSpecifications=_ec2_tags("subnet", "sim2real-mwaa-plug-edge"),
    )["Subnet"]["SubnetId"]
    ctx.on_cleanup(later(lambda: _ec2_delete(ec2, "delete_subnet", SubnetId=edge)))
    edge_routes = ec2.create_route_table(
        VpcId=vpc, TagSpecifications=_ec2_tags("route-table", "sim2real-mwaa-plug-edge-rt")
    )["RouteTable"]["RouteTableId"]
    ctx.on_cleanup(later(lambda: _ec2_delete(ec2, "delete_route_table", RouteTableId=edge_routes)))
    ec2.create_route(RouteTableId=edge_routes, DestinationCidrBlock="0.0.0.0/0", GatewayId=gateway)
    edge_link = ec2.associate_route_table(RouteTableId=edge_routes, SubnetId=edge)["AssociationId"]
    ctx.on_cleanup(later(lambda: _ec2_delete(ec2, "disassociate_route_table", AssociationId=edge_link)))

    eip = ec2.allocate_address(
        Domain="vpc", TagSpecifications=_ec2_tags("elastic-ip", "sim2real-mwaa-plug-eip")
    )["AllocationId"]
    ctx.on_cleanup(later(lambda: _gone_ok(
        lambda: ec2.release_address(AllocationId=eip), "InvalidAllocationID.NotFound"
    )))
    nat = ec2.create_nat_gateway(
        SubnetId=edge, AllocationId=eip,
        TagSpecifications=_ec2_tags("natgateway", "sim2real-mwaa-plug-nat"),
    )["NatGateway"]["NatGatewayId"]
    ctx.on_cleanup(later(lambda: _nat_teardown(ec2, nat)))
    ec2.get_waiter("nat_gateway_available").wait(
        NatGatewayIds=[nat], WaiterConfig={"Delay": 2, "MaxAttempts": 240}
    )

    inner_routes = ec2.create_route_table(
        VpcId=vpc, TagSpecifications=_ec2_tags("route-table", "sim2real-mwaa-plug-inner-rt")
    )["RouteTable"]["RouteTableId"]
    ctx.on_cleanup(later(lambda: _ec2_delete(ec2, "delete_route_table", RouteTableId=inner_routes)))
    ec2.create_route(RouteTableId=inner_routes, DestinationCidrBlock="0.0.0.0/0", NatGatewayId=nat)
    inner = []
    for octet, zone in ((1, zones[0]), (2, zones[1])):
        sid = ec2.create_subnet(
            VpcId=vpc, CidrBlock=f"10.117.{octet}.0/24", AvailabilityZone=zone,
            TagSpecifications=_ec2_tags("subnet", f"sim2real-mwaa-plug-inner-{octet}"),
        )["Subnet"]["SubnetId"]
        ctx.on_cleanup(later(lambda s=sid: _ec2_delete(ec2, "delete_subnet", SubnetId=s)))
        link = ec2.associate_route_table(RouteTableId=inner_routes, SubnetId=sid)["AssociationId"]
        ctx.on_cleanup(later(lambda a=link: _ec2_delete(ec2, "disassociate_route_table", AssociationId=a)))
        inner.append(sid)

    group = ec2.create_security_group(
        VpcId=vpc, GroupName=ctx.unique_name("sim2real-mwaa-plug-sg-"),
        Description="sim2real environment members reach one another",
        TagSpecifications=_ec2_tags("security-group", "sim2real-mwaa-plug-sg"),
    )["GroupId"]
    ctx.on_cleanup(later(lambda: _ec2_delete(ec2, "delete_security_group", GroupId=group)))
    ec2.authorize_security_group_ingress(
        GroupId=group, IpPermissions=[{"IpProtocol": "-1", "UserIdGroupPairs": [{"GroupId": group}]}]
    )
    return {"SubnetIds": inner, "SecurityGroupIds": [group]}


def _remove_environment(ctx, airflow, name: str):
    """Wait out any operation in flight, delete the environment, then wait until it is gone."""
    end = time.monotonic() + 3300
    status = None
    deleted = False
    while time.monotonic() < end:
        try:
            status = airflow.get_environment(Name=name)["Environment"]["Status"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if not deleted and status not in _BUSY and status != "DELETING":
            _gone_ok(lambda: airflow.delete_environment(Name=name), "ResourceNotFoundException")
            deleted = True
        time.sleep(2)
    raise AssertionError(f"environment still {status!r} when its teardown ran out of time")


def _drop_log_groups(ctx, name: str):
    """Delete any airflow-<name>- log group the environment left behind."""
    logs = ctx.client("logs")
    prefix = f"airflow-{name}-"
    for page in logs.get_paginator("describe_log_groups").paginate(logGroupNamePrefix=prefix):
        for group in page["logGroups"]:
            _gone_ok(
                lambda g=group["logGroupName"]: logs.delete_log_group(logGroupName=g),
                "ResourceNotFoundException",
            )


def _while_role_settles(fn):
    """Retry ``fn`` while IAM has not yet made the new role assumable or its policy effective."""
    pause = 2.0
    for attempt in range(10):
        try:
            return fn()
        except ClientError as exc:
            msg = exc.response["Error"].get("Message", "")
            settling = msg.startswith("Failed to assume role") or msg.startswith(
                "Provided role does not have sufficient permissions"
            )
            if exc.response["Error"]["Code"] != "ValidationException" or not settling or attempt == 9:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 30.0)


def _await_available(ctx, airflow, name: str) -> dict:
    end = _deadline(ctx, 3000.0)
    status = None
    while time.monotonic() < end:
        env = airflow.get_environment(Name=name)["Environment"]
        status = env["Status"]
        if status == "AVAILABLE":
            return env
        assert status not in _TERMINAL_FAILURES, f"environment settled on {status!r}, not AVAILABLE"
        time.sleep(2)
    raise AssertionError(f"environment was still {status!r} when the wait for AVAILABLE ran out")


@tags("axis:happy-path", "cap:c1", "cap:c4", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """CreateEnvironment given a PluginsS3Path without a version pins the archive's latest S3 object
    version, and the AVAILABLE environment refuses an AirflowVersion outside the supported set
    while keeping its version.

    Reference: https://docs.aws.amazon.com/mwaa/latest/API/API_CreateEnvironment.html
    Reference: https://docs.aws.amazon.com/mwaa/latest/API/API_UpdateEnvironment.html
    Reference: https://docs.aws.amazon.com/mwaa/latest/userguide/configuring-dag-import-plugins.html
    """
    airflow = ctx.client("mwaa")
    name = ctx.unique_name("sim2real-mwaa-plug-")
    later = _after_environment(airflow, name)
    bucket, first_version, latest_version = _staging_bucket(ctx, later)
    role_arn = _worker_role(ctx, name, bucket, later)
    network = _private_network(ctx, later)

    request = dict(
        Name=name,
        AirflowVersion=_AIRFLOW_VERSION,
        ExecutionRoleArn=role_arn,
        SourceBucketArn=f"arn:{role_arn.split(':')[1]}:s3:::{bucket}",
        DagS3Path=_DAGS_PREFIX,
        PluginsS3Path=_PLUGINS_KEY,
        NetworkConfiguration=network,
        EnvironmentClass="mw1.micro",
        MinWorkers=1,
        MaxWorkers=1,
        WebserverAccessMode="PUBLIC_ONLY",
        Tags={"sim2real": CHECK},
    )
    ctx.on_cleanup(lambda: _drop_log_groups(ctx, name))
    ctx.on_cleanup(lambda: _remove_environment(ctx, airflow, name))
    created = _while_role_settles(lambda: airflow.create_environment(**request))
    partition = role_arn.split(":")[1]
    assert created["Arn"] == f"arn:{partition}:airflow:{ctx.region}:{ctx.account}:environment/{name}", (
        f"the create returned an ARN of an unexpected form: {created['Arn']!r}"
    )

    env = _await_available(ctx, airflow, name)
    observed = (env.get("PluginsS3Path"), env.get("PluginsS3ObjectVersion"), env.get("AirflowVersion"))
    assert observed == (_PLUGINS_KEY, latest_version, _AIRFLOW_VERSION), (
        "with no PluginsS3ObjectVersion the environment should pin the archive's latest version "
        f"and keep the requested Airflow version; got {observed!r} "
        f"(the first upload's version pinned: {observed[1] == first_version})"
    )
    before = env.get("LastUpdate")

    upgrade = _refusal(
        lambda: airflow.update_environment(Name=name, AirflowVersion=_UNSUPPORTED_VERSION)
    )
    assert upgrade == (
        "ValidationException",
        f"The Airflow version is invalid: {_UNSUPPORTED_VERSION}. "
        "Please refer to AWS documentation for the supported versions.",
    ), f"an Airflow version outside the supported set should be refused; got {upgrade!r}"

    after = airflow.get_environment(Name=name)["Environment"]
    kept = (after["Status"], after.get("AirflowVersion"), after.get("LastUpdate"))
    assert kept == ("AVAILABLE", _AIRFLOW_VERSION, before), (
        "the refused upgrade should leave the environment AVAILABLE on its version with no new "
        f"update record; got {kept!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
