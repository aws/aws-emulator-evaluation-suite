"""copy-auto-scaling-group-without-a-group-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "copy-auto-scaling-group-without-a-group-rejected"
GROUP = "validation"
SERVICES = ["codedeploy"]

NET_CIDR = "10.74.0.0/16"
SUBNET_CIDR = "10.74.8.0/24"
AMI_PARAMETER = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"
GROUP_ID_RE = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")


def _error(fn):
    """``(code, message)`` of the refusal ``fn`` raises; an unexpected success raises too."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _ignore_missing(undo, *not_found):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""
    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in not_found:
                raise
    return run_undo


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A blue/green deployment group that copies an Auto Scaling group but names none is refused,
    and is not created; the identical request naming the check's own group then succeeds.

    Reference: https://docs.aws.amazon.com/codedeploy/latest/APIReference/API_GreenFleetProvisioningOption.html
    """
    cd = ctx.client("codedeploy")
    ec2 = ctx.client("ec2")
    asg = ctx.client("autoscaling")
    base = ctx.unique_name("sim2real-bgnone-")

    role_arn = _service_role(ctx, base)
    vpc_id, subnet_id = _network(ctx, ec2, base)
    tg_name = _target_group(ctx, vpc_id, base)
    lt_id = _launch_template(ctx, ec2, base)
    _empty_fleet(ctx, asg, base, lt_id, subnet_id)

    cd.create_application(applicationName=base, computePlatform="Server",
                          tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_ignore_missing(lambda: cd.delete_application(applicationName=base),
                                   "ApplicationDoesNotExistException"))
    ctx.on_cleanup(_ignore_missing(
        lambda: cd.delete_deployment_group(applicationName=base, deploymentGroupName=base),
        "DeploymentGroupDoesNotExistException", "ApplicationDoesNotExistException"))

    request = {
        "applicationName": base, "deploymentGroupName": base, "serviceRoleArn": role_arn,
        "deploymentStyle": {"deploymentType": "BLUE_GREEN",
                            "deploymentOption": "WITH_TRAFFIC_CONTROL"},
        "loadBalancerInfo": {"targetGroupInfoList": [{"name": tg_name}]},
        "blueGreenDeploymentConfiguration": {
            "greenFleetProvisioningOption": {"action": "COPY_AUTO_SCALING_GROUP"},
            "deploymentReadyOption": {"actionOnTimeout": "CONTINUE_DEPLOYMENT"},
            "terminateBlueInstancesOnDeploymentSuccess": {"action": "TERMINATE",
                                                          "terminationWaitTimeInMinutes": 5},
        },
    }
    got = _refusal(cd, request)
    assert got == (
        "InvalidBlueGreenDeploymentConfigurationException",
        "Exactly one AutoScaling group must be specified when selecting the "
        "COPY_AUTO_SCALING_GROUP green fleet provisioning option."), (
        f"a copy-the-group configuration with no Auto Scaling group gave {got!r}"
    )
    listed = cd.list_deployment_groups(applicationName=base)["deploymentGroups"]
    assert listed == [], f"the refused group must not exist; the application lists {listed!r}"

    created = _create(cd, {**request, "autoScalingGroups": [base]})
    assert GROUP_ID_RE.match(created["deploymentGroupId"]), (
        f"CreateDeploymentGroup returned id {created['deploymentGroupId']!r}"
    )
    info = cd.get_deployment_group(applicationName=base,
                                   deploymentGroupName=base)["deploymentGroupInfo"]
    option = info["blueGreenDeploymentConfiguration"]["greenFleetProvisioningOption"]
    assert option == {"action": "COPY_AUTO_SCALING_GROUP"}, (
        f"the created group stores greenFleetProvisioningOption {option!r}"
    )
    names = [g["name"] for g in info.get("autoScalingGroups", [])]
    assert names == [base], f"the created group lists Auto Scaling groups {names!r}"


def _service_role(ctx, base):
    iam = ctx.client("iam")
    name = f"{base}-deploy"
    iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Principal": {"Service": "codedeploy.amazonaws.com"},
            "Action": "sts:AssumeRole"}]}),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )

    def _drop():
        for pname in iam.list_role_policies(RoleName=name)["PolicyNames"]:
            iam.delete_role_policy(RoleName=name, PolicyName=pname)
        iam.delete_role(RoleName=name)

    ctx.on_cleanup(_ignore_missing(_drop, "NoSuchEntity"))
    iam.put_role_policy(RoleName=name, PolicyName="inline", PolicyDocument=json.dumps({
        "Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Resource": "*", "Action": [
            "autoscaling:Describe*", "autoscaling:PutLifecycleHook",
            "autoscaling:DeleteLifecycleHook", "autoscaling:CreateOrUpdateTags",
            "autoscaling:CompleteLifecycleAction", "autoscaling:RecordLifecycleActionHeartbeat",
            "autoscaling:UpdateAutoScalingGroup", "autoscaling:SuspendProcesses",
            "autoscaling:ResumeProcesses",
            "ec2:Describe*", "elasticloadbalancing:Describe*", "tag:GetResources"]}]}))
    return iam.get_role(RoleName=name)["Role"]["Arn"]


def _refusal(cd, request):
    """The refusal of ``request``, retried only while CodeDeploy cannot yet assume the new role."""
    delay = 2.0
    for attempt in range(10):
        got = _error(lambda: cd.create_deployment_group(**request))
        if got[0] != "InvalidRoleException" or attempt == 9:
            return got
        time.sleep(delay)
        delay = min(delay * 2, 20.0)
    return got


def _create(cd, request):
    """CreateDeploymentGroup, retried only while IAM has not yet propagated the new role."""
    delay = 2.0
    for attempt in range(10):
        try:
            return cd.create_deployment_group(**request)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidRoleException" or attempt == 9:
                raise
        time.sleep(delay)
        delay = min(delay * 2, 20.0)
    raise AssertionError("CreateDeploymentGroup was never attempted")


def _network(ctx, ec2, base):
    """A VPC and one subnet with no route out: the group launches nothing."""
    zone = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]}])["AvailabilityZones"])
    assert zone, "no available availability zone in the region"
    spec = [{"Key": "Name", "Value": base}, {"Key": "sim2real", "Value": CHECK}]
    vpc_id = ec2.create_vpc(CidrBlock=NET_CIDR, TagSpecifications=[
        {"ResourceType": "vpc", "Tags": spec}])["Vpc"]["VpcId"]
    ctx.on_cleanup(_ignore_missing(lambda: ec2.delete_vpc(VpcId=vpc_id), "InvalidVpcID.NotFound"))
    subnet_id = ec2.create_subnet(VpcId=vpc_id, CidrBlock=SUBNET_CIDR, AvailabilityZone=zone[0],
                                  TagSpecifications=[{"ResourceType": "subnet", "Tags": spec}]
                                  )["Subnet"]["SubnetId"]
    ctx.on_cleanup(_ignore_missing(lambda: ec2.delete_subnet(SubnetId=subnet_id),
                                   "InvalidSubnetID.NotFound"))
    return vpc_id, subnet_id


def _target_group(ctx, vpc_id, base):
    elb = ctx.client("elbv2")
    arn = elb.create_target_group(Name=base[:32], Protocol="HTTP", Port=80, VpcId=vpc_id,
                                  TargetType="instance",
                                  Tags=[{"Key": "sim2real", "Value": CHECK}])["TargetGroups"][0][
        "TargetGroupArn"]
    ctx.on_cleanup(_ignore_missing(lambda: elb.delete_target_group(TargetGroupArn=arn),
                                   "TargetGroupNotFound"))
    return base[:32]


def _launch_template(ctx, ec2, base):
    ami = ctx.client("ssm").get_parameter(Name=AMI_PARAMETER)["Parameter"]["Value"]
    assert re.match(r"^ami-[0-9a-f]{8,17}$", ami), f"{AMI_PARAMETER} holds {ami!r}"
    lt_id = ec2.create_launch_template(
        LaunchTemplateName=base,
        LaunchTemplateData={"ImageId": ami, "InstanceType": "t3.micro"},
        TagSpecifications=[{"ResourceType": "launch-template",
                            "Tags": [{"Key": "sim2real", "Value": CHECK}]}],
    )["LaunchTemplate"]["LaunchTemplateId"]
    ctx.on_cleanup(_ignore_missing(lambda: ec2.delete_launch_template(LaunchTemplateId=lt_id),
                                   "InvalidLaunchTemplateId.NotFound"))
    return lt_id


def _empty_fleet(ctx, asg, name, lt_id, subnet_id):
    """An Auto Scaling group of capacity 0, deleted and waited out at the end."""
    asg.create_auto_scaling_group(
        AutoScalingGroupName=name,
        LaunchTemplate={"LaunchTemplateId": lt_id, "Version": "$Latest"},
        MinSize=0, MaxSize=0, DesiredCapacity=0, VPCZoneIdentifier=subnet_id,
        Tags=[{"Key": "sim2real", "Value": CHECK, "PropagateAtLaunch": True}],
    )

    def _drop():
        if not asg.describe_auto_scaling_groups(AutoScalingGroupNames=[name])["AutoScalingGroups"]:
            return
        asg.delete_auto_scaling_group(AutoScalingGroupName=name, ForceDelete=True)
        deadline = time.monotonic() + 180
        delay = 2.0
        while asg.describe_auto_scaling_groups(AutoScalingGroupNames=[name])["AutoScalingGroups"]:
            if time.monotonic() > deadline:
                raise AssertionError(f"the Auto Scaling group {name!r} is still deleting")
            time.sleep(delay)
            delay = min(delay * 1.5, 10.0)

    ctx.on_cleanup(_drop)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
