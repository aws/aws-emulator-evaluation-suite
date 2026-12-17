"""update-deployment-group-naming-its-asg-reinstalls-a-deleted-launch-hook."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-deployment-group-naming-its-asg-reinstalls-a-deleted-launch-hook"
GROUP = "auto-scaling-hooks"
SERVICES = ["autoscaling", "codedeploy"]

_ASG_ACTIONS = [
    "autoscaling:PutLifecycleHook",
    "autoscaling:DeleteLifecycleHook",
    "autoscaling:CompleteLifecycleAction",
    "autoscaling:RecordLifecycleActionHeartbeat",
    "autoscaling:SuspendProcesses",
    "autoscaling:ResumeProcesses",
]
_READ_ACTIONS = [
    "autoscaling:DescribeAutoScalingGroups",
    "autoscaling:DescribeAutoScalingInstances",
    "autoscaling:DescribeLifecycleHooks",
    "ec2:DescribeInstances",
    "ec2:DescribeInstanceStatus",
    "tag:GetResources",
]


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


def _until(read, ok, what: str, budget_s: float = 60.0):
    """Poll ``read()`` until ``ok`` holds on its result; raise naming ``what`` and the last value."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if ok(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} never held within {budget_s}s; last read {value!r}")
        time.sleep(1.0)


def _service_role(ctx) -> str:
    """A role CodeDeploy assumes, allowed to manage Auto Scaling lifecycle hooks and processes."""
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-xsvc-cdrole-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "codedeploy.amazonaws.com"},
            "Action": "sts:AssumeRole",
        }],
    }
    arn = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    # CodeDeploy checks these actions against every resource, so they cannot be scoped to one group.
    policy = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": _ASG_ACTIONS + _READ_ACTIONS, "Resource": "*"}],
    }
    iam.put_role_policy(RoleName=name, PolicyName="hooks", PolicyDocument=json.dumps(policy))
    ctx.on_cleanup(
        _teardown(lambda: iam.delete_role_policy(RoleName=name, PolicyName="hooks"), "NoSuchEntity")
    )
    return arn


def _empty_asg(ctx, asg_name: str, cidr_octet: int) -> None:
    """An Auto Scaling group of capacity zero in a subnet of the check's own VPC."""
    ec2 = ctx.client("ec2")
    autoscaling = ctx.client("autoscaling")
    label = [{"Key": "sim2real", "Value": CHECK}]

    def spec(kind):
        return [{"ResourceType": kind, "Tags": label}]

    vpc = ec2.create_vpc(
        CidrBlock=f"10.{cidr_octet}.0.0/24", TagSpecifications=spec("vpc")
    )["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_vpc(VpcId=vpc), "InvalidVpcID.NotFound"))
    offered = {
        o["Location"]
        for o in ec2.describe_instance_type_offerings(
            LocationType="availability-zone",
            Filters=[{"Name": "instance-type", "Values": ["t3.micro"]}],
        )["InstanceTypeOfferings"]
    }
    zones = sorted(
        z["ZoneName"]
        for z in ec2.describe_availability_zones(
            Filters=[{"Name": "state", "Values": ["available"]}]
        )["AvailabilityZones"]
        if z["ZoneName"] in offered
    )
    assert zones, f"no available zone offers t3.micro; offerings were {sorted(offered)!r}"
    subnet = ec2.create_subnet(
        VpcId=vpc,
        CidrBlock=f"10.{cidr_octet}.0.0/26",
        AvailabilityZone=zones[0],
        TagSpecifications=spec("subnet"),
    )["Subnet"]["SubnetId"]
    ctx.on_cleanup(
        _teardown(lambda: ec2.delete_subnet(SubnetId=subnet), "InvalidSubnetID.NotFound")
    )
    image = ctx.client("ssm").get_parameter(
        Name="/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"
    )["Parameter"]["Value"]
    template = ctx.unique_name("sim2real-xsvc-lt-")
    ec2.create_launch_template(
        LaunchTemplateName=template,
        LaunchTemplateData={"ImageId": image, "InstanceType": "t3.micro"},
        TagSpecifications=spec("launch-template"),
    )
    ctx.on_cleanup(_teardown(
        lambda: ec2.delete_launch_template(LaunchTemplateName=template),
        "InvalidLaunchTemplateName.NotFoundException",
    ))
    autoscaling.create_auto_scaling_group(
        AutoScalingGroupName=asg_name,
        MinSize=0,
        MaxSize=0,
        DesiredCapacity=0,
        LaunchTemplate={"LaunchTemplateName": template, "Version": "$Latest"},
        VPCZoneIdentifier=subnet,
        Tags=[{"Key": "sim2real", "Value": CHECK, "PropagateAtLaunch": False}],
    )

    def drop_group() -> None:
        def present():
            return autoscaling.describe_auto_scaling_groups(
                AutoScalingGroupNames=[asg_name]
            )["AutoScalingGroups"]

        if present():
            autoscaling.delete_auto_scaling_group(AutoScalingGroupName=asg_name, ForceDelete=True)
        _until(present, lambda groups: not groups, f"deletion of {asg_name}", budget_s=180.0)

    ctx.on_cleanup(drop_group)


def _deployment_group(ctx, app: str, name: str, role_arn: str, **extra) -> None:
    """Create the deployment group, waiting out the role's propagation with a bounded retry."""
    cd = ctx.client("codedeploy")
    for attempt in range(10):
        try:
            cd.create_deployment_group(
                applicationName=app, deploymentGroupName=name, serviceRoleArn=role_arn, **extra
            )
            break
        except ClientError as exc:
            # A just-created role is not assumable by CodeDeploy for some seconds.
            if exc.response["Error"]["Code"] != "InvalidRoleException" or attempt == 9:
                raise
            time.sleep(min(2.0 * 2 ** attempt, 16.0))
    ctx.on_cleanup(_teardown(
        lambda: cd.delete_deployment_group(applicationName=app, deploymentGroupName=name),
        "DeploymentGroupDoesNotExistException", "ApplicationDoesNotExistException",
    ))


def _launch_hooks(ctx, asg_name: str) -> list:
    """Names of the group's lifecycle hooks on the instance-launching transition."""
    hooks = ctx.client("autoscaling").describe_lifecycle_hooks(
        AutoScalingGroupName=asg_name
    )["LifecycleHooks"]
    return sorted(
        h["LifecycleHookName"]
        for h in hooks
        if h["LifecycleTransition"] == "autoscaling:EC2_INSTANCE_LAUNCHING"
    )


def _members(ctx, app: str, name: str) -> list:
    """The Auto Scaling groups the deployment group records, with their hook names."""
    info = ctx.client("codedeploy").get_deployment_group(
        applicationName=app, deploymentGroupName=name
    )["deploymentGroupInfo"]
    return info["autoScalingGroups"]


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Naming an Auto Scaling group again in UpdateDeploymentGroup reregisters it: a launch hook
    deleted from the group out of band is installed again under the name the deployment group records.

    Reference: https://docs.aws.amazon.com/codedeploy/latest/userguide/integrations-aws-auto-scaling.html
    Reference: https://docs.aws.amazon.com/codedeploy/latest/APIReference/API_UpdateDeploymentGroup.html
    """
    cd = ctx.client("codedeploy")
    autoscaling = ctx.client("autoscaling")
    asg_name = ctx.unique_name("sim2real-xsvc-asg-")
    role_arn = _service_role(ctx)
    _empty_asg(ctx, asg_name, 71)

    app = ctx.unique_name("sim2real-xsvc-app-")
    cd.create_application(applicationName=app, computePlatform="Server")
    ctx.on_cleanup(_teardown(
        lambda: cd.delete_application(applicationName=app), "ApplicationDoesNotExistException"
    ))
    dg = ctx.unique_name("sim2real-xsvc-dg-")
    _deployment_group(ctx, app, dg, role_arn, autoScalingGroups=[asg_name])

    members = _members(ctx, app, dg)
    assert [m["name"] for m in members] == [asg_name], (
        f"the deployment group records Auto Scaling groups {[m['name'] for m in members]!r}, "
        f"expected only its own group"
    )
    recorded = members[0]["hook"]
    _until(lambda: _launch_hooks(ctx, asg_name), lambda hooks: hooks == [recorded],
           "the recorded launch hook being the group's only launch hook")

    autoscaling.delete_lifecycle_hook(AutoScalingGroupName=asg_name, LifecycleHookName=recorded)
    _until(lambda: _launch_hooks(ctx, asg_name), lambda hooks: hooks == [],
           "the deleted launch hook leaving the Auto Scaling group")

    cd.update_deployment_group(
        applicationName=app, currentDeploymentGroupName=dg, autoScalingGroups=[asg_name]
    )

    after = _members(ctx, app, dg)
    assert [m["name"] for m in after] == [asg_name], (
        f"after the update the deployment group records {[m['name'] for m in after]!r}, "
        f"expected only its own Auto Scaling group"
    )
    reinstalled = after[0]["hook"]
    hooks = _until(lambda: _launch_hooks(ctx, asg_name), lambda found: found == [reinstalled],
                   "the reregistered launch hook appearing on the Auto Scaling group")
    hook = autoscaling.describe_lifecycle_hooks(
        AutoScalingGroupName=asg_name, LifecycleHookNames=hooks
    )["LifecycleHooks"][0]
    assert hook["DefaultResult"] == "ABANDON", (
        f"the reinstalled launch hook defaults to {hook['DefaultResult']!r}, expected 'ABANDON'"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
