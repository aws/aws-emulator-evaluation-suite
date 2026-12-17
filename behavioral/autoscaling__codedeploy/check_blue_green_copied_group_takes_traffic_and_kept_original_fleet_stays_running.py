"""blue-green-copied-group-takes-traffic-and-kept-original-fleet-stays-running."""
from __future__ import annotations

import base64
import io
import json
import re
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "blue-green-copied-group-takes-traffic-and-kept-original-fleet-stays-running"
GROUP = "blue-green"
SERVICES = ["autoscaling", "codedeploy"]

_BUDGET_S = 1500
_FLEET = 2
_INSTANCE_TYPE = "t3.micro"
_AMI_PARAM = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"
_LABEL = [{"Key": "sim2real", "Value": CHECK}]
_ENDED = {"Succeeded", "Failed", "Stopped"}

# The web server starts first so the load balancer sees the host healthy; the agent follows.
_USER_DATA = """#!/bin/bash
mkdir -p /srv/www && echo ok > /srv/www/index.html
nohup python3 -m http.server 80 --directory /srv/www >/dev/null 2>&1 &
dnf install -y ruby
cd /tmp && curl -fsSL -o install https://aws-codedeploy-{region}.s3.{region}.amazonaws.com/latest/install
chmod +x ./install && ./install auto
systemctl enable --now codedeploy-agent
"""


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _left(ctx, cap: float) -> float:
    """``cap`` seconds, held under what the runner's budget still allows."""
    left = ctx.time_left()
    left = float(_BUDGET_S) if left is None else left
    return max(5.0, min(cap, left - 120.0))


def _shaped(pattern: str, value, what: str):
    """``value`` when it has the documented form ``pattern``; raise naming ``what`` otherwise."""
    assert isinstance(value, str) and re.fullmatch(pattern, value), f"{what} has shape {value!r}"
    return value


def _until(read, ok, what: str, budget_s: float):
    """Poll ``read()`` until ``ok`` holds on its result; raise naming ``what`` and the last value."""
    deadline = time.monotonic() + budget_s
    delay = 2.0
    while True:
        value = read()
        if ok(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} never held within {budget_s:.0f}s; last read {value!r}")
        time.sleep(delay)
        # Backs off so a long provisioning wait stays a few dozen reads.
        delay = min(delay * 1.5, 20.0)


def _retry_dependency(fn, budget_s: float = 300.0) -> None:
    """Delete once a released dependency lets it; ENIs of terminated hosts detach late."""
    deadline = time.monotonic() + budget_s
    delay = 2.0
    while True:
        try:
            fn()
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code.endswith(".NotFound") or code == "Gateway.NotAttached":
                return
            if code != "DependencyViolation" or time.monotonic() > deadline:
                raise
            time.sleep(delay)
            delay = min(delay * 2, 15.0)


def _bundle_bucket(ctx) -> dict:
    """An S3 revision of an empty appspec, in a bucket the check owns."""
    s3 = ctx.client("s3")
    bucket = ctx.unique_name("sim2real-xsvc-bg-").lower()
    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=bucket)
    else:
        s3.create_bucket(
            Bucket=bucket, CreateBucketConfiguration={"LocationConstraint": ctx.region}
        )

    def empty_and_delete() -> None:
        for obj in s3.list_objects_v2(Bucket=bucket).get("Contents", []):
            s3.delete_object(Bucket=bucket, Key=obj["Key"])
        s3.delete_bucket(Bucket=bucket)

    ctx.on_cleanup(_teardown(empty_and_delete, "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": _LABEL})
    payload = io.BytesIO()
    with zipfile.ZipFile(payload, "w") as zf:
        zf.writestr("appspec.yml", "version: 0.0\nos: linux\n")
    s3.put_object(Bucket=bucket, Key="release.zip", Body=payload.getvalue())
    return {
        "bucket": bucket,
        "revision": {
            "revisionType": "S3",
            "s3Location": {"bucket": bucket, "key": "release.zip", "bundleType": "zip"},
        },
    }


def _host_profile(ctx, bucket: str) -> tuple[str, str]:
    """An instance profile whose role may read only the check's revision bucket."""
    iam = ctx.client("iam")
    role = ctx.unique_name("sim2real-xsvc-bghost-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "ec2.amazonaws.com"},
                       "Action": "sts:AssumeRole"}],
    }
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(trust), Tags=_LABEL
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    _shaped(rf"arn:[a-z-]+:iam::{ctx.account}:role/{re.escape(role)}", role_arn, "host role ARN")
    read = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "s3:GetObject",
                       "Resource": f"arn:aws:s3:::{bucket}/*"}],
    }
    iam.put_role_policy(RoleName=role, PolicyName="revision", PolicyDocument=json.dumps(read))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=role, PolicyName="revision"), "NoSuchEntity"))
    profile = ctx.unique_name("sim2real-xsvc-bgprof-")
    profile_arn = iam.create_instance_profile(
        InstanceProfileName=profile, Tags=_LABEL
    )["InstanceProfile"]["Arn"]
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_instance_profile(InstanceProfileName=profile), "NoSuchEntity"))
    _shaped(rf"arn:[a-z-]+:iam::{ctx.account}:instance-profile/{re.escape(profile)}",
            profile_arn, "instance profile ARN")
    iam.add_role_to_instance_profile(InstanceProfileName=profile, RoleName=role)
    ctx.on_cleanup(_teardown(
        lambda: iam.remove_role_from_instance_profile(InstanceProfileName=profile, RoleName=role),
        "NoSuchEntity"))
    return profile_arn, role_arn


def _deployer_role(ctx, host_role_arn: str) -> str:
    """The role CodeDeploy assumes to copy the group, launch hosts and move them on the target group."""
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-xsvc-bgcd-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "codedeploy.amazonaws.com"},
                       "Action": "sts:AssumeRole"}],
    }
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(trust), Tags=_LABEL
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    _shaped(rf"arn:[a-z-]+:iam::{ctx.account}:role/{re.escape(name)}", arn, "deployer role ARN")
    actions = [
        "autoscaling:CompleteLifecycleAction", "autoscaling:DeleteLifecycleHook",
        "autoscaling:DescribeAutoScalingGroups", "autoscaling:DescribeAutoScalingInstances",
        "autoscaling:DescribeLifecycleHooks", "autoscaling:PutLifecycleHook",
        "autoscaling:RecordLifecycleActionHeartbeat", "autoscaling:CreateAutoScalingGroup",
        "autoscaling:CreateOrUpdateTags", "autoscaling:UpdateAutoScalingGroup",
        "autoscaling:EnableMetricsCollection", "autoscaling:DescribePolicies",
        "autoscaling:DescribeScheduledActions", "autoscaling:DescribeNotificationConfigurations",
        "autoscaling:SuspendProcesses", "autoscaling:ResumeProcesses",
        "autoscaling:AttachLoadBalancers", "autoscaling:AttachLoadBalancerTargetGroups",
        "autoscaling:PutScalingPolicy", "autoscaling:PutScheduledUpdateGroupAction",
        "autoscaling:PutNotificationConfiguration", "autoscaling:PutWarmPool",
        "autoscaling:DescribeWarmPool", "autoscaling:DescribeScalingActivities",
        "autoscaling:DeleteAutoScalingGroup",
        "ec2:DescribeInstances", "ec2:DescribeInstanceStatus", "ec2:TerminateInstances",
        "ec2:RunInstances", "ec2:CreateTags", "ec2:DescribeLaunchTemplateVersions",
        "tag:GetResources", "cloudwatch:DescribeAlarms",
        "elasticloadbalancing:DescribeLoadBalancerAttributes",
        "elasticloadbalancing:DescribeTargetGroupAttributes",
        "elasticloadbalancing:DescribeLoadBalancers", "elasticloadbalancing:DescribeInstanceHealth",
        "elasticloadbalancing:DescribeTargetGroups", "elasticloadbalancing:DescribeTargetHealth",
        "elasticloadbalancing:RegisterTargets", "elasticloadbalancing:DeregisterTargets",
    ]
    policy = {
        "Version": "2012-10-17",
        "Statement": [
            # CodeDeploy acts on groups and hosts it names at deploy time, so these take every resource.
            {"Effect": "Allow", "Action": actions, "Resource": "*"},
            {"Effect": "Allow", "Action": "iam:PassRole", "Resource": host_role_arn},
        ],
    }
    iam.put_role_policy(RoleName=name, PolicyName="bluegreen", PolicyDocument=json.dumps(policy))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=name, PolicyName="bluegreen"), "NoSuchEntity"))
    return arn


def _network(ctx) -> dict:
    """A VPC with two public subnets in zones offering the host type, an ALB and a host group."""
    ec2 = ctx.client("ec2")

    def spec(kind):
        return [{"ResourceType": kind, "Tags": _LABEL}]

    offered = {
        o["Location"]
        for o in ec2.describe_instance_type_offerings(
            LocationType="availability-zone",
            Filters=[{"Name": "instance-type", "Values": [_INSTANCE_TYPE]}],
        )["InstanceTypeOfferings"]
    }
    zones = sorted(
        z["ZoneName"]
        for z in ec2.describe_availability_zones(
            Filters=[{"Name": "state", "Values": ["available"]}]
        )["AvailabilityZones"]
        if z["ZoneName"] in offered
    )
    assert len(zones) >= 2, f"two available zones must offer {_INSTANCE_TYPE}; got {zones!r}"
    vpc = ec2.create_vpc(CidrBlock="10.86.0.0/16", TagSpecifications=spec("vpc"))["Vpc"]["VpcId"]
    ctx.on_cleanup(lambda: _retry_dependency(lambda: ec2.delete_vpc(VpcId=vpc)))
    _shaped(r"vpc-[0-9a-f]{8,17}", vpc, "VPC id")
    igw = ec2.create_internet_gateway(
        TagSpecifications=spec("internet-gateway"))["InternetGateway"]["InternetGatewayId"]
    ctx.on_cleanup(lambda: _retry_dependency(
        lambda: ec2.delete_internet_gateway(InternetGatewayId=igw)))
    _shaped(r"igw-[0-9a-f]{8,17}", igw, "internet gateway id")
    ec2.attach_internet_gateway(InternetGatewayId=igw, VpcId=vpc)
    ctx.on_cleanup(lambda: _retry_dependency(
        lambda: ec2.detach_internet_gateway(InternetGatewayId=igw, VpcId=vpc)))
    table = ec2.create_route_table(
        VpcId=vpc, TagSpecifications=spec("route-table"))["RouteTable"]["RouteTableId"]
    ctx.on_cleanup(lambda: _retry_dependency(lambda: ec2.delete_route_table(RouteTableId=table)))
    _shaped(r"rtb-[0-9a-f]{8,17}", table, "route table id")
    ec2.create_route(RouteTableId=table, DestinationCidrBlock="0.0.0.0/0", GatewayId=igw)
    subnets = []
    for index, zone in enumerate(zones[:2]):
        subnet = ec2.create_subnet(
            VpcId=vpc, CidrBlock=f"10.86.{index}.0/24", AvailabilityZone=zone,
            TagSpecifications=spec("subnet"),
        )["Subnet"]["SubnetId"]
        ctx.on_cleanup(lambda s=subnet: _retry_dependency(lambda: ec2.delete_subnet(SubnetId=s)))
        _shaped(r"subnet-[0-9a-f]{8,17}", subnet, "subnet id")
        ec2.modify_subnet_attribute(SubnetId=subnet, MapPublicIpOnLaunch={"Value": True})
        assoc = ec2.associate_route_table(RouteTableId=table, SubnetId=subnet)["AssociationId"]
        ctx.on_cleanup(lambda a=assoc: _retry_dependency(
            lambda: ec2.disassociate_route_table(AssociationId=a)))
        _shaped(r"rtbassoc-[0-9a-f]{8,17}", assoc, "route table association id")
        subnets.append(subnet)
    # The balancer's group takes no ingress at all; hosts admit port 80 only from it.
    lb_sg = ec2.create_security_group(
        GroupName=ctx.unique_name("sim2real-xsvc-bglb-"), Description="sim2real balancer",
        VpcId=vpc, TagSpecifications=spec("security-group"),
    )["GroupId"]
    ctx.on_cleanup(lambda: _retry_dependency(lambda: ec2.delete_security_group(GroupId=lb_sg)))
    _shaped(r"sg-[0-9a-f]{8,17}", lb_sg, "balancer security group id")
    host_sg = ec2.create_security_group(
        GroupName=ctx.unique_name("sim2real-xsvc-bghost-"), Description="sim2real hosts",
        VpcId=vpc, TagSpecifications=spec("security-group"),
    )["GroupId"]
    ctx.on_cleanup(lambda: _retry_dependency(lambda: ec2.delete_security_group(GroupId=host_sg)))
    _shaped(r"sg-[0-9a-f]{8,17}", host_sg, "host security group id")
    ec2.authorize_security_group_ingress(
        GroupId=host_sg,
        IpPermissions=[{"IpProtocol": "tcp", "FromPort": 80, "ToPort": 80,
                        "UserIdGroupPairs": [{"GroupId": lb_sg}]}],
    )
    return {"vpc": vpc, "subnets": subnets, "lb_sg": lb_sg, "host_sg": host_sg}


def _balancer(ctx, net: dict) -> tuple[str, str, str]:
    """An internal ALB whose listener forwards to one target group with no deregistration delay."""
    elbv2 = ctx.client("elbv2")
    tg_name = ctx.unique_name("sim2real-bgtg-")
    tg_arn = elbv2.create_target_group(
        Name=tg_name, Protocol="HTTP", Port=80, VpcId=net["vpc"],
        TargetType="instance", HealthCheckPath="/", HealthCheckIntervalSeconds=5,
        HealthCheckTimeoutSeconds=2, HealthyThresholdCount=2, Tags=_LABEL,
    )["TargetGroups"][0]["TargetGroupArn"]

    def drop_target_group() -> None:
        # The deleted balancer's listener lets go of the group a little after the balancer is gone.
        delay = 2.0
        for attempt in range(10):
            try:
                elbv2.delete_target_group(TargetGroupArn=tg_arn)
                return
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "ResourceInUse" or attempt == 9:
                    raise
            time.sleep(delay)
            delay = min(delay * 2, 30.0)

    ctx.on_cleanup(_teardown(drop_target_group, "TargetGroupNotFound"))
    _shaped(
        rf"arn:[a-z-]+:elasticloadbalancing:{re.escape(ctx.region)}:{ctx.account}:"
        rf"targetgroup/{re.escape(tg_name)}/[0-9a-f]{{16}}", tg_arn, "target group ARN")
    elbv2.modify_target_group_attributes(
        TargetGroupArn=tg_arn,
        Attributes=[{"Key": "deregistration_delay.timeout_seconds", "Value": "0"}],
    )
    lb_name = ctx.unique_name("sim2real-bglb-")
    lb_arn = elbv2.create_load_balancer(
        Name=lb_name, Subnets=net["subnets"],
        SecurityGroups=[net["lb_sg"]], Scheme="internal", Type="application", Tags=_LABEL,
    )["LoadBalancers"][0]["LoadBalancerArn"]

    def balancers():
        try:
            return elbv2.describe_load_balancers(LoadBalancerArns=[lb_arn])["LoadBalancers"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "LoadBalancerNotFound":
                raise
            return []

    def drop_balancer() -> None:
        elbv2.delete_load_balancer(LoadBalancerArn=lb_arn)
        _until(balancers, lambda found: not found, "load balancer gone", 300.0)

    ctx.on_cleanup(_teardown(drop_balancer, "LoadBalancerNotFound"))
    _shaped(
        rf"arn:[a-z-]+:elasticloadbalancing:{re.escape(ctx.region)}:{ctx.account}:"
        rf"loadbalancer/app/{re.escape(lb_name)}/[0-9a-f]{{16}}", lb_arn, "load balancer ARN")
    elbv2.create_listener(
        LoadBalancerArn=lb_arn, Protocol="HTTP", Port=80,
        DefaultActions=[{"Type": "forward", "TargetGroupArn": tg_arn}],
    )
    return balancers, tg_arn, tg_name


def _drop_group(ctx, name: str) -> None:
    """Force-delete an Auto Scaling group and wait until its hosts and the group are gone."""
    autoscaling = ctx.client("autoscaling")
    ec2 = ctx.client("ec2")
    found = autoscaling.describe_auto_scaling_groups(AutoScalingGroupNames=[name])
    hosts = [i["InstanceId"] for g in found["AutoScalingGroups"] for i in g["Instances"]]
    if not found["AutoScalingGroups"]:
        return
    try:
        autoscaling.delete_auto_scaling_group(AutoScalingGroupName=name, ForceDelete=True)
    except ClientError as exc:
        message = exc.response["Error"].get("Message", "")
        if "in progress" not in message:
            raise
    if hosts:
        _until(
            lambda: {i["State"]["Name"] for r in ec2.describe_instances(InstanceIds=hosts)[
                "Reservations"] for i in r["Instances"]},
            lambda seen: seen == {"terminated"}, f"hosts of {name!r} terminated", 600.0,
        )
    _until(
        lambda: autoscaling.describe_auto_scaling_groups(
            AutoScalingGroupNames=[name])["AutoScalingGroups"],
        lambda groups: not groups, f"Auto Scaling group {name!r} gone", 300.0,
    )


def _in_service(ctx, name: str, count: int, budget_s: float) -> list[str]:
    """The ids of ``count`` InService hosts of group ``name``, once it has them."""
    autoscaling = ctx.client("autoscaling")

    def read():
        groups = autoscaling.describe_auto_scaling_groups(
            AutoScalingGroupNames=[name])["AutoScalingGroups"]
        return groups[0]["Instances"] if groups else []

    hosts = _until(
        read,
        lambda inst: len(inst) == count and all(i["LifecycleState"] == "InService" for i in inst),
        f"{count} InService hosts in {name!r}", budget_s,
    )
    return sorted(_shaped(r"i-[0-9a-f]{8,17}", i["InstanceId"], f"host id in {name!r}")
                  for i in hosts)


def _healthy_targets(elbv2, tg_arn: str) -> dict:
    """Every target the group holds, by id, with its health state."""
    found = elbv2.describe_target_health(TargetGroupArn=tg_arn)["TargetHealthDescriptions"]
    return {t["Target"]["Id"]: t["TargetHealth"]["State"] for t in found}


@tags("axis:happy-path", "concern:data-plane", "dp:api", "plane:data", "cap:c3", "cap:c4")
def run(ctx) -> None:
    """A blue/green deployment that copies the group moves the target group to the copy's hosts
    alone, the originals leave it only after traffic reached every replacement, and
    KEEP_ALIVE keeps them running in their own group.

    Reference: https://docs.aws.amazon.com/codedeploy/latest/userguide/deployment-groups-create-blue-green.html
    Reference: https://docs.aws.amazon.com/codedeploy/latest/APIReference/API_BlueInstanceTerminationOption.html
    """
    cd = ctx.client("codedeploy")
    ec2 = ctx.client("ec2")
    elbv2 = ctx.client("elbv2")
    autoscaling = ctx.client("autoscaling")
    ssm = ctx.client("ssm")

    rev = _bundle_bucket(ctx)
    profile_arn, host_role_arn = _host_profile(ctx, rev["bucket"])
    net = _network(ctx)
    balancers, tg_arn, tg_name = _balancer(ctx, net)
    _until(balancers, lambda found: found and found[0]["State"]["Code"] == "active",
           "load balancer active", _left(ctx, 400.0))

    ami = ssm.get_parameter(Name=_AMI_PARAM)["Parameter"]["Value"]
    assert ami.startswith("ami-"), f"the public AL2023 parameter gave {ami!r}"
    template = ctx.unique_name("sim2real-xsvc-bglt-")
    ec2.create_launch_template(
        LaunchTemplateName=template,
        LaunchTemplateData={
            "ImageId": ami,
            "InstanceType": _INSTANCE_TYPE,
            "IamInstanceProfile": {"Arn": profile_arn},
            "SecurityGroupIds": [net["host_sg"]],
            "MetadataOptions": {"HttpTokens": "required"},
            "UserData": base64.b64encode(
                _USER_DATA.format(region=ctx.region).encode()).decode(),
            "TagSpecifications": [{"ResourceType": "instance", "Tags": _LABEL},
                                  {"ResourceType": "volume", "Tags": _LABEL}],
        },
        TagSpecifications=[{"ResourceType": "launch-template", "Tags": _LABEL}],
    )
    ctx.on_cleanup(_teardown(
        lambda: ec2.delete_launch_template(LaunchTemplateName=template),
        "InvalidLaunchTemplateName.NotFoundException"))

    blue_group = ctx.unique_name("sim2real-xsvc-bgblue-")
    autoscaling.create_auto_scaling_group(
        AutoScalingGroupName=blue_group,
        LaunchTemplate={"LaunchTemplateName": template, "Version": "$Latest"},
        MinSize=_FLEET, MaxSize=_FLEET, DesiredCapacity=_FLEET,
        VPCZoneIdentifier=",".join(net["subnets"]),
        Tags=[{"Key": "sim2real", "Value": CHECK, "PropagateAtLaunch": True}],
    )
    ctx.on_cleanup(lambda: _drop_group(ctx, blue_group))
    blue = _in_service(ctx, blue_group, _FLEET, _left(ctx, 420.0))
    elbv2.register_targets(TargetGroupArn=tg_arn, Targets=[{"Id": i} for i in blue])
    before = _until(
        lambda: _healthy_targets(elbv2, tg_arn),
        lambda held: held == {i: "healthy" for i in blue},
        "the original hosts healthy on the target group", _left(ctx, 420.0),
    )
    assert sorted(before) == blue, f"target group held {before!r} before deploying"

    role_arn = _deployer_role(ctx, host_role_arn)
    app = ctx.unique_name("sim2real-xsvc-bgapp-")
    cd.create_application(applicationName=app, computePlatform="Server",
                          tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_teardown(
        lambda: cd.delete_application(applicationName=app), "ApplicationDoesNotExistException"))
    group = ctx.unique_name("sim2real-xsvc-bgdg-")
    for attempt in range(10):
        try:
            cd.create_deployment_group(
                applicationName=app, deploymentGroupName=group, serviceRoleArn=role_arn,
                autoScalingGroups=[blue_group],
                deploymentConfigName="CodeDeployDefault.OneAtATime",
                deploymentStyle={"deploymentType": "BLUE_GREEN",
                                 "deploymentOption": "WITH_TRAFFIC_CONTROL"},
                blueGreenDeploymentConfiguration={
                    "terminateBlueInstancesOnDeploymentSuccess": {"action": "KEEP_ALIVE"},
                    "deploymentReadyOption": {"actionOnTimeout": "CONTINUE_DEPLOYMENT"},
                    "greenFleetProvisioningOption": {"action": "COPY_AUTO_SCALING_GROUP"},
                },
                loadBalancerInfo={"targetGroupInfoList": [{"name": tg_name}]},
            )
            break
        except ClientError as exc:
            # A role created moments ago may not be assumable by CodeDeploy yet.
            if exc.response["Error"]["Code"] != "InvalidRoleException" or attempt == 9:
                raise
            time.sleep(min(2.0 * 2 ** attempt, 20.0))

    def drop_copies() -> None:
        """Stop a deployment still running, then delete every group CodeDeploy copied for it."""
        for dep in cd.list_deployments(applicationName=app, deploymentGroupName=group)[
                "deployments"]:
            status = cd.get_deployment(deploymentId=dep)["deploymentInfo"]["status"]
            if status not in _ENDED:
                cd.stop_deployment(deploymentId=dep, autoRollbackEnabled=False)
                _until(lambda d=dep: cd.get_deployment(deploymentId=d)["deploymentInfo"]["status"],
                       lambda s: s in _ENDED, f"deployment {dep!r} ended", 600.0)
        pager = autoscaling.get_paginator("describe_auto_scaling_groups")
        for page in pager.paginate():
            for found in page["AutoScalingGroups"]:
                if found["AutoScalingGroupName"].startswith(f"CodeDeploy_{group}_d-"):
                    _drop_group(ctx, found["AutoScalingGroupName"])

    ctx.on_cleanup(drop_copies)
    dep_id = cd.create_deployment(
        applicationName=app, deploymentGroupName=group, revision=rev["revision"],
    )["deploymentId"]
    assert dep_id.startswith("d-") and len(dep_id) == 11, f"deployment id {dep_id!r}"
    info = _until(
        lambda: cd.get_deployment(deploymentId=dep_id)["deploymentInfo"],
        lambda d: d["status"] in _ENDED, f"deployment {dep_id!r} terminal", _left(ctx, 1200.0),
    )
    assert info["status"] == "Succeeded", (
        f"blue/green deployment ended {info['status']!r}: {info.get('errorInformation')!r}"
    )

    target_ids = []
    for page in cd.get_paginator("list_deployment_targets").paginate(deploymentId=dep_id):
        target_ids += page["targetIds"]
    targets = cd.batch_get_deployment_targets(
        deploymentId=dep_id, targetIds=target_ids)["deploymentTargets"]
    by_label: dict[str, dict] = {"Blue": {}, "Green": {}}
    for target in targets:
        inst = target["instanceTarget"]
        target_id = _shaped(r"i-[0-9a-f]{8,17}", inst["targetId"], "deployment target id")
        by_label[inst["instanceLabel"]][target_id] = {
            e["lifecycleEventName"]: e for e in inst["lifecycleEvents"]}
    assert sorted(by_label["Blue"]) == blue, (
        f"Blue targets {sorted(by_label['Blue'])!r}, expected the original hosts {blue!r}")
    green = sorted(by_label["Green"])
    assert len(green) == _FLEET and not set(green) & set(blue), (
        f"Green targets {green!r} should be {_FLEET} new hosts, apart from {blue!r}")

    moved = [ev["AllowTraffic"] for ev in by_label["Green"].values()]
    blocked = [ev["BlockTraffic"] for ev in by_label["Blue"].values()]
    assert all(e["status"] == "Succeeded" for e in moved + blocked), (
        f"AllowTraffic {[e['status'] for e in moved]!r}, "
        f"BlockTraffic {[e['status'] for e in blocked]!r}")
    last_allowed = max(e["endTime"] for e in moved)
    first_blocked = min(e["startTime"] for e in blocked)
    assert last_allowed <= first_blocked, (
        f"the originals began leaving at {first_blocked!r}, before traffic reached every "
        f"replacement at {last_allowed!r}")

    held = _until(
        lambda: _healthy_targets(elbv2, tg_arn),
        lambda h: sorted(h) == green, "the target group holding only the replacements",
        _left(ctx, 120.0),
    )
    assert held == {i: "healthy" for i in green}, f"target group after the deployment {held!r}"

    dg = cd.get_deployment_group(applicationName=app, deploymentGroupName=group)[
        "deploymentGroupInfo"]
    copies = [g["name"] for g in dg["autoScalingGroups"]]
    assert len(copies) == 1 and copies[0].startswith(f"CodeDeploy_{group}_{dep_id}"), (
        f"deployment group now names {copies!r}, expected the copy made for {dep_id!r}")
    assert _in_service(ctx, copies[0], _FLEET, 60.0) == green, (
        f"the copied group's hosts differ from the Green targets {green!r}")

    kept = _in_service(ctx, blue_group, _FLEET, 60.0)
    assert kept == blue, f"original group holds {kept!r}, expected its hosts {blue!r} kept"
    states = {
        i["InstanceId"]: i["State"]["Name"]
        for r in ec2.describe_instances(InstanceIds=blue)["Reservations"] for i in r["Instances"]
    }
    assert states == {i: "running" for i in blue}, f"original hosts after KEEP_ALIVE {states!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
