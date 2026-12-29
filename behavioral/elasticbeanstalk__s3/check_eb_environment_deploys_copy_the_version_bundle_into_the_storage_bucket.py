"""eb-environment-deploys-copy-the-version-bundle-into-the-storage-bucket."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "eb-environment-deploys-copy-the-version-bundle-into-the-storage-bucket"
GROUP = "environment-storage"
SERVICES = ["elasticbeanstalk", "s3"]

# A Python web process from the standard library only, so the platform installs nothing.
_SERVER = (
    "import os\n"
    "from http.server import BaseHTTPRequestHandler, HTTPServer\n"
    "BODY = open(os.path.join(os.path.dirname(__file__), 'marker.txt'), 'rb').read()\n"
    "class H(BaseHTTPRequestHandler):\n"
    "    def do_GET(self):\n"
    "        self.send_response(200)\n"
    "        self.end_headers()\n"
    "        self.wfile.write(BODY)\n"
    "HTTPServer(('127.0.0.1', int(os.environ.get('PORT', '8000'))), H).serve_forever()\n"
)


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the given not-found codes mean it is already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _bundle(marker: str) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("Procfile", "web: python3 server.py\n")
        zf.writestr("server.py", _SERVER)
        zf.writestr("marker.txt", marker)
    return buf.getvalue()


def _until(read, done, *, budget_s: float, what: str):
    """Poll ``read()`` every 2 s until ``done(value)``; raise naming ``what`` on timeout."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} did not happen within {budget_s:.0f} s; last read {value!r}")
        time.sleep(2)


def _keys(s3, bucket: str, prefix: str) -> list:
    out = []
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket, Prefix=prefix):
        out.extend(o["Key"] for o in page.get("Contents", []))
    return out


def _purge_prefix(s3, bucket: str, prefix: str) -> None:
    """Delete what the environment left under its own prefix of the storage bucket."""
    for key in _keys(s3, bucket, prefix):
        s3.delete_object(Bucket=bucket, Key=key)


def _drop_bucket(s3, bucket: str) -> None:
    for key in _keys(s3, bucket, ""):
        s3.delete_object(Bucket=bucket, Key=key)
    s3.delete_bucket(Bucket=bucket)


def _env(eb, name: str):
    envs = eb.describe_environments(EnvironmentNames=[name], IncludeDeleted=False)["Environments"]
    return envs[0] if envs else None


def _terminate(eb, name: str, budget_s: float) -> None:
    """Terminate the environment and wait until it reads Terminated."""
    current = _env(eb, name)
    if current is None or current["Status"] == "Terminated":
        return
    if current["Status"] != "Terminating":
        eb.terminate_environment(EnvironmentName=name)
    _until(lambda: _env(eb, name), lambda e: e is None or e["Status"] == "Terminated",
           budget_s=budget_s, what=f"environment {name} reaching Terminated")


def _drop_application(eb, app: str) -> None:
    eb.delete_application(ApplicationName=app, TerminateEnvByForce=True)
    _until(lambda: eb.describe_applications(ApplicationNames=[app])["Applications"],
           lambda apps: not apps, budget_s=180, what=f"application {app} leaving the list")


def _network(ctx, ec2, marker: str):
    """A VPC with one public subnet and a security group that admits nothing inbound."""
    tags_ = [{"Key": "sim2real", "Value": marker}, {"Key": "Name", "Value": marker}]
    vpc = ec2.create_vpc(CidrBlock="10.71.0.0/16",
                         TagSpecifications=[{"ResourceType": "vpc", "Tags": tags_}])["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda: _delete_network(ec2, vpc), "InvalidVpcID.NotFound"))
    ec2.get_waiter("vpc_available").wait(VpcIds=[vpc], WaiterConfig={"Delay": 2, "MaxAttempts": 60})
    igw = ec2.create_internet_gateway(TagSpecifications=[
        {"ResourceType": "internet-gateway", "Tags": tags_}])["InternetGateway"]["InternetGatewayId"]
    ec2.attach_internet_gateway(InternetGatewayId=igw, VpcId=vpc)
    offered = {o["Location"] for o in ec2.describe_instance_type_offerings(
        LocationType="availability-zone",
        Filters=[{"Name": "instance-type", "Values": ["t3.micro"]}])["InstanceTypeOfferings"]}
    zones = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]}])["AvailabilityZones"]
        if z["ZoneName"] in offered)
    assert zones, f"no available zone offers t3.micro; offerings were {sorted(offered)!r}"
    subnet = ec2.create_subnet(VpcId=vpc, CidrBlock="10.71.1.0/24", AvailabilityZone=zones[0],
                               TagSpecifications=[{"ResourceType": "subnet", "Tags": tags_}]
                               )["Subnet"]["SubnetId"]
    table = ec2.create_route_table(VpcId=vpc, TagSpecifications=[
        {"ResourceType": "route-table", "Tags": tags_}])["RouteTable"]["RouteTableId"]
    ec2.create_route(RouteTableId=table, DestinationCidrBlock="0.0.0.0/0", GatewayId=igw)
    ec2.associate_route_table(RouteTableId=table, SubnetId=subnet)
    group = ec2.create_security_group(
        GroupName=marker, Description="sim2real environment instances, no inbound rules", VpcId=vpc,
        TagSpecifications=[{"ResourceType": "security-group", "Tags": tags_}])["GroupId"]
    return vpc, subnet, group


def _delete_network(ec2, vpc: str) -> None:
    """Delete the VPC's groups, subnets, routes and gateway, waiting out interfaces still draining."""
    flt = [{"Name": "vpc-id", "Values": [vpc]}]
    deadline = time.monotonic() + 300
    delay = 2.0
    for attempt in range(10):
        try:
            for g in ec2.describe_security_groups(Filters=flt)["SecurityGroups"]:
                if g["GroupName"] != "default":
                    ec2.delete_security_group(GroupId=g["GroupId"])
            for sn in ec2.describe_subnets(Filters=flt)["Subnets"]:
                ec2.delete_subnet(SubnetId=sn["SubnetId"])
            for rt in ec2.describe_route_tables(Filters=flt)["RouteTables"]:
                if not any(a.get("Main") for a in rt.get("Associations", [])):
                    ec2.delete_route_table(RouteTableId=rt["RouteTableId"])
            for gw in ec2.describe_internet_gateways(
                    Filters=[{"Name": "attachment.vpc-id", "Values": [vpc]}])["InternetGateways"]:
                ec2.detach_internet_gateway(InternetGatewayId=gw["InternetGatewayId"], VpcId=vpc)
                ec2.delete_internet_gateway(InternetGatewayId=gw["InternetGatewayId"])
            ec2.delete_vpc(VpcId=vpc)
            return
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in ("DependencyViolation", "InvalidGroup.InUse"):
                raise
            if attempt == 9 or time.monotonic() > deadline:
                raise
            time.sleep(delay)
            delay = min(delay * 2, 30.0)


def _roles(ctx, iam, marker: str, storage: str):
    """An instance profile allowed only the storage bucket, and the environment's service role."""
    def trust(service):
        return json.dumps({"Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Principal": {"Service": service}, "Action": "sts:AssumeRole"}]})

    instance_role = ctx.unique_name("sim2real-xsvc-ebi-")
    service_role = ctx.unique_name("sim2real-xsvc-ebs-")
    profile = ctx.unique_name("sim2real-xsvc-ebp-")
    tag = [{"Key": "sim2real", "Value": marker}]

    iam.create_role(RoleName=instance_role, AssumeRolePolicyDocument=trust("ec2.amazonaws.com"), Tags=tag)
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=instance_role), "NoSuchEntity"))
    iam.put_role_policy(RoleName=instance_role, PolicyName="storage", PolicyDocument=json.dumps({
        "Version": "2012-10-17", "Statement": [
            {"Effect": "Allow", "Action": ["s3:GetObject", "s3:PutObject"],
             "Resource": f"arn:aws:s3:::{storage}/*"},
            {"Effect": "Allow", "Action": ["s3:ListBucket", "s3:GetBucketLocation"],
             "Resource": f"arn:aws:s3:::{storage}"}]}))
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(
        RoleName=instance_role, PolicyName="storage"), "NoSuchEntity"))

    iam.create_role(RoleName=service_role,
                    AssumeRolePolicyDocument=trust("elasticbeanstalk.amazonaws.com"), Tags=tag)
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=service_role), "NoSuchEntity"))
    iam.put_role_policy(RoleName=service_role, PolicyName="monitor", PolicyDocument=json.dumps({
        "Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Resource": "*", "Action": [
            "ec2:DescribeInstances", "ec2:DescribeInstanceStatus", "ec2:DescribeAddresses",
            "ec2:AssociateAddress", "ec2:GetConsoleOutput", "ec2:DescribeSecurityGroups",
            "autoscaling:DescribeAutoScalingGroups", "autoscaling:DescribeAutoScalingInstances",
            "autoscaling:DescribeScalingActivities", "autoscaling:DescribeNotificationConfigurations",
            "elasticloadbalancing:DescribeInstanceHealth",
            "elasticloadbalancing:DescribeLoadBalancers", "elasticloadbalancing:DescribeTargetHealth"]}]}))
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(
        RoleName=service_role, PolicyName="monitor"), "NoSuchEntity"))

    iam.create_instance_profile(InstanceProfileName=profile, Tags=tag)
    ctx.on_cleanup(_teardown(lambda: iam.delete_instance_profile(InstanceProfileName=profile),
                             "NoSuchEntity"))
    iam.add_role_to_instance_profile(InstanceProfileName=profile, RoleName=instance_role)
    ctx.on_cleanup(_teardown(lambda: iam.remove_role_from_instance_profile(
        InstanceProfileName=profile, RoleName=instance_role), "NoSuchEntity"))
    return profile, service_role


def _stack(eb) -> str:
    """The newest Amazon Linux 2023 Python solution stack the service offers."""
    stacks = eb.list_available_solution_stacks()["SolutionStacks"]
    python = [s for s in stacks if "Amazon Linux 2023" in s and " running Python " in s]
    assert python, f"no Amazon Linux 2023 Python solution stack is offered among {len(stacks)}"
    return python[0]


def _version(ctx, eb, s3, app, bucket, label, marker):
    body = _bundle(marker)
    key = f"bundles/{label}.zip"
    s3.put_object(Bucket=bucket, Key=key, Body=body)
    eb.create_application_version(ApplicationName=app, VersionLabel=label,
                                  SourceBundle={"S3Bucket": bucket, "S3Key": key})
    ctx.on_cleanup(_teardown(lambda: eb.delete_application_version(
        ApplicationName=app, VersionLabel=label, DeleteSourceBundle=False), "InvalidParameterValue"))
    return body


def _copies(s3, storage: str, prefix: str, body: bytes) -> list:
    """Keys under ``prefix`` whose bytes equal ``body``."""
    return [k for k in _keys(s3, storage, prefix)
            if s3.get_object(Bucket=storage, Key=k)["Body"].read() == body]


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "concern:deploy", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """Launching an environment and deploying a second version each store that version's bundle,
    byte for byte, in the account's Elastic Beanstalk bucket under the environment's own prefix.

    Reference: https://docs.aws.amazon.com/elasticbeanstalk/latest/dg/AWSHowTo.S3.html
    """
    eb = ctx.client("elasticbeanstalk")
    s3 = ctx.client("s3")
    ec2 = ctx.client("ec2")
    iam = ctx.client("iam")
    marker = ctx.unique_name("sim2real-xsvc-ebenv-")
    left = ctx.time_left()
    left = 1800.0 if left is None else left

    storage = eb.create_storage_location()["S3Bucket"]
    assert storage == f"elasticbeanstalk-{ctx.region}-{ctx.account}", (
        f"CreateStorageLocation named {storage!r}")

    bucket = ctx.unique_name("sim2real-xsvc-ebsrc-").lower()
    extra = {}
    if ctx.region != "us-east-1":
        extra["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(Bucket=bucket, **extra)
    ctx.on_cleanup(_teardown(lambda: _drop_bucket(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": marker}]})

    profile, service_role = _roles(ctx, iam, marker, storage)
    vpc, subnet, group = _network(ctx, ec2, marker)

    app = ctx.unique_name("sim2real-xsvc-ebenv-app-")
    eb.create_application(ApplicationName=app, Tags=[{"Key": "sim2real", "Value": marker}])
    ctx.on_cleanup(_teardown(lambda: _drop_application(eb, app), "InvalidParameterValue"))
    first = _version(ctx, eb, s3, app, bucket, "first", f"first {marker}")
    second = _version(ctx, eb, s3, app, bucket, "second", f"second {marker}")

    env_name = ctx.unique_name("sim2real-ebenv-")[:40]
    options = [
        {"Namespace": "aws:elasticbeanstalk:environment", "OptionName": "EnvironmentType",
         "Value": "SingleInstance"},
        {"Namespace": "aws:elasticbeanstalk:environment", "OptionName": "ServiceRole",
         "Value": service_role},
        {"Namespace": "aws:elasticbeanstalk:healthreporting:system", "OptionName": "SystemType",
         "Value": "basic"},
        {"Namespace": "aws:autoscaling:launchconfiguration", "OptionName": "InstanceType",
         "Value": "t3.micro"},
        {"Namespace": "aws:autoscaling:launchconfiguration", "OptionName": "IamInstanceProfile",
         "Value": profile},
        {"Namespace": "aws:autoscaling:launchconfiguration",
         "OptionName": "DisableDefaultEC2SecurityGroup", "Value": "true"},
        {"Namespace": "aws:autoscaling:launchconfiguration", "OptionName": "SecurityGroups",
         "Value": group},
        {"Namespace": "aws:ec2:vpc", "OptionName": "VPCId", "Value": vpc},
        {"Namespace": "aws:ec2:vpc", "OptionName": "Subnets", "Value": subnet},
        {"Namespace": "aws:ec2:vpc", "OptionName": "AssociatePublicIpAddress", "Value": "true"},
    ]
    stack = _stack(eb)
    # A new role or instance profile is refused until it reaches Elastic Beanstalk.
    created = None
    for attempt in range(8):
        try:
            created = eb.create_environment(
                ApplicationName=app, EnvironmentName=env_name, VersionLabel="first",
                SolutionStackName=stack, OptionSettings=options,
                Tags=[{"Key": "sim2real", "Value": marker}])
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidParameterValue" or attempt == 7:
                raise
            time.sleep(2 ** min(attempt, 4))
    env_id = created["EnvironmentId"]
    prefix = f"resources/environments/{env_id}/"
    logs_prefix = f"resources/environments/logs/deployments/{env_id}/"
    ctx.on_cleanup(_teardown(lambda: _purge_prefix(s3, storage, logs_prefix), "NoSuchBucket"))
    ctx.on_cleanup(_teardown(lambda: _purge_prefix(s3, storage, prefix), "NoSuchBucket"))
    ctx.on_cleanup(_teardown(lambda: _terminate(eb, env_name, 900), "InvalidParameterValue"))
    assert created["VersionLabel"] == "first", f"CreateEnvironment answered {created['VersionLabel']!r}"
    assert env_id.startswith("e-") and len(env_id) > 2, f"environment id has shape {env_id[:2]!r}"

    ready = _until(lambda: _env(eb, env_name),
                   lambda e: e is not None and e["Status"] == "Ready" and e["Health"] == "Green",
                   budget_s=max(60.0, min(1200.0, left - 600)), what="the environment launch")
    assert (ready["Status"], ready["Health"], ready["VersionLabel"]) == ("Ready", "Green", "first"), (
        f"the launched environment reads {ready['Status']!r}, {ready['Health']!r}, "
        f"{ready['VersionLabel']!r}")
    found = _copies(s3, storage, prefix, first)
    assert found == [f"{prefix}_runtime/_versions/{app}/first"], (
        f"no object under the environment's prefix of {storage} holds the first bundle; keys: "
        f"{[k[len(prefix):] for k in _keys(s3, storage, prefix)]!r}")

    eb.update_environment(EnvironmentName=env_name, VersionLabel="second")
    updated = _until(lambda: _env(eb, env_name),
                     lambda e: (e is not None and e["Status"] == "Ready" and e["Health"] == "Green"
                                and e["VersionLabel"] == "second"),
                     budget_s=600, what="the second version's deployment")
    assert updated["Health"] == "Green", f"after the update the environment health is {updated['Health']!r}"
    found_second = _copies(s3, storage, prefix, second)
    assert found_second == [f"{prefix}_runtime/_versions/{app}/second"], (
        f"no object under the environment's prefix of {storage} holds the second bundle; keys: "
        f"{[k[len(prefix):] for k in _keys(s3, storage, prefix)]!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
