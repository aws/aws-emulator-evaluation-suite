"""blue-green-copy-of-two-auto-scaling-groups-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "blue-green-copy-of-two-auto-scaling-groups-rejected"
GROUP = "blue-green"
SERVICES = ["autoscaling", "codedeploy"]

_LABEL = [{"Key": "sim2real", "Value": CHECK}]
_AMI_PARAM = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"
_HOOK_PREFIX = "CodeDeploy-managed-automatic-launch-deployment-hook-"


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


def _refusal(call) -> tuple[str, str]:
    """The (code, message) a call is refused with; raise when it is accepted."""
    try:
        call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError("the call was accepted, expected a refusal")


def _until(read, ok, what: str, budget_s: float = 90.0):
    """Poll ``read()`` until ``ok`` holds; raise naming ``what`` and the last value."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if ok(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} never held within {budget_s:.0f}s; last read {value!r}")
        time.sleep(2.0)


def _role(ctx) -> str:
    """A role CodeDeploy assumes, allowed to place hooks on the check's groups."""
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-xsvc-bg2-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "codedeploy.amazonaws.com"},
                       "Action": "sts:AssumeRole"}],
    }
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(trust), Tags=_LABEL
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    policy = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            # Hook placement is authorized against every group, so it cannot be narrowed here.
            "Action": [
                "autoscaling:DescribeAutoScalingGroups", "autoscaling:DescribeLifecycleHooks",
                "autoscaling:PutLifecycleHook", "autoscaling:DeleteLifecycleHook",
                "autoscaling:CompleteLifecycleAction", "autoscaling:RecordLifecycleActionHeartbeat",
                "ec2:DescribeInstances", "ec2:DescribeInstanceStatus", "tag:GetResources",
                "elasticloadbalancing:DescribeTargetGroups",
                "elasticloadbalancing:DescribeTargetHealth",
            ],
            "Resource": "*",
        }],
    }
    iam.put_role_policy(RoleName=name, PolicyName="hooks", PolicyDocument=json.dumps(policy))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=name, PolicyName="hooks"), "NoSuchEntity"))
    return arn


def _empty_groups(ctx, count: int) -> list[str]:
    """``count`` Auto Scaling groups of capacity zero on one launch template in the check's VPC."""
    ec2 = ctx.client("ec2")
    autoscaling = ctx.client("autoscaling")

    def spec(kind):
        return [{"ResourceType": kind, "Tags": _LABEL}]

    vpc = ec2.create_vpc(CidrBlock="10.87.0.0/24", TagSpecifications=spec("vpc"))["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_vpc(VpcId=vpc), "InvalidVpcID.NotFound"))
    zone = sorted(
        z["ZoneName"] for z in ec2.describe_availability_zones(
            Filters=[{"Name": "state", "Values": ["available"]}])["AvailabilityZones"]
    )[0]
    subnet = ec2.create_subnet(
        VpcId=vpc, CidrBlock="10.87.0.0/26", AvailabilityZone=zone,
        TagSpecifications=spec("subnet"),
    )["Subnet"]["SubnetId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_subnet(SubnetId=subnet), "InvalidSubnetID.NotFound"))
    ami = ctx.client("ssm").get_parameter(Name=_AMI_PARAM)["Parameter"]["Value"]
    template = ctx.unique_name("sim2real-xsvc-bg2lt-")
    ec2.create_launch_template(
        LaunchTemplateName=template,
        LaunchTemplateData={"ImageId": ami, "InstanceType": "t3.micro"},
        TagSpecifications=spec("launch-template"),
    )
    ctx.on_cleanup(_teardown(
        lambda: ec2.delete_launch_template(LaunchTemplateName=template),
        "InvalidLaunchTemplateName.NotFoundException"))
    names = []
    for _ in range(count):
        name = ctx.unique_name("sim2real-xsvc-bg2asg-")
        autoscaling.create_auto_scaling_group(
            AutoScalingGroupName=name,
            LaunchTemplate={"LaunchTemplateName": template, "Version": "$Latest"},
            MinSize=0, MaxSize=0, DesiredCapacity=0, VPCZoneIdentifier=subnet,
            Tags=[{"Key": "sim2real", "Value": CHECK, "PropagateAtLaunch": True}],
        )

        def drop(n=name) -> None:
            autoscaling.delete_auto_scaling_group(AutoScalingGroupName=n, ForceDelete=True)
            _until(lambda: autoscaling.describe_auto_scaling_groups(
                AutoScalingGroupNames=[n])["AutoScalingGroups"], lambda g: not g,
                f"group {n!r} gone", 180.0)

        ctx.on_cleanup(drop)
        names.append(name)
    return names


def _hooks(autoscaling, group: str) -> list[str]:
    """Names of the CodeDeploy launch hooks on ``group``."""
    found = autoscaling.describe_lifecycle_hooks(AutoScalingGroupName=group)["LifecycleHooks"]
    return [h["LifecycleHookName"] for h in found
            if h["LifecycleHookName"].startswith(_HOOK_PREFIX)]


@tags("axis:rejection", "concern:negative-classes", "cap:c1")
def run(ctx) -> None:
    """A blue/green group that copies its Auto Scaling group takes exactly one: naming two is
    refused with InvalidBlueGreenDeploymentConfigurationException and leaves no group or hook,
    while naming one is accepted and hooks only that group.

    Reference: https://docs.aws.amazon.com/codedeploy/latest/userguide/deployment-groups-create-blue-green.html
    """
    cd = ctx.client("codedeploy")
    autoscaling = ctx.client("autoscaling")
    role_arn = _role(ctx)
    first, second = _empty_groups(ctx, 2)
    app = ctx.unique_name("sim2real-xsvc-bg2app-")
    cd.create_application(applicationName=app, computePlatform="Server",
                          tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_teardown(
        lambda: cd.delete_application(applicationName=app), "ApplicationDoesNotExistException"))

    def create(group: str, asgs: list[str]):
        return lambda: cd.create_deployment_group(
            applicationName=app, deploymentGroupName=group, serviceRoleArn=role_arn,
            autoScalingGroups=asgs,
            deploymentStyle={"deploymentType": "BLUE_GREEN",
                             "deploymentOption": "WITH_TRAFFIC_CONTROL"},
            blueGreenDeploymentConfiguration={
                "terminateBlueInstancesOnDeploymentSuccess": {"action": "KEEP_ALIVE"},
                "deploymentReadyOption": {"actionOnTimeout": "CONTINUE_DEPLOYMENT"},
                "greenFleetProvisioningOption": {"action": "COPY_AUTO_SCALING_GROUP"},
            },
            loadBalancerInfo={"targetGroupInfoList": [{"name": "sim2real-unused-tg"}]},
        )

    refused_name = ctx.unique_name("sim2real-xsvc-bg2two-")
    for attempt in range(10):
        code, message = _refusal(create(refused_name, [first, second]))
        # A role created moments ago may not be assumable by CodeDeploy yet.
        if code != "InvalidRoleException":
            break
        time.sleep(min(2.0 * 2 ** attempt, 20.0))
    assert (code, message) == (
        "InvalidBlueGreenDeploymentConfigurationException",
        "Exactly one AutoScaling group must be specified when selecting the "
        "COPY_AUTO_SCALING_GROUP green fleet provisioning option.",
    ), (
        f"two copied groups gave {(code, message)!r}")
    absent = _refusal(lambda: cd.get_deployment_group(
        applicationName=app, deploymentGroupName=refused_name))
    assert absent == (
        "DeploymentGroupDoesNotExistException",
        f"No Deployment Group found for name: {refused_name}",
    ), f"the refused group reads back {absent!r}"
    assert _hooks(autoscaling, first) == [] and _hooks(autoscaling, second) == [], (
        f"hooks after the refusal: {_hooks(autoscaling, first)!r}, {_hooks(autoscaling, second)!r}")

    accepted = ctx.unique_name("sim2real-xsvc-bg2one-")
    group_id = create(accepted, [first])()["deploymentGroupId"]
    assert len(group_id) == 36, f"deployment group id {group_id!r}"
    info = cd.get_deployment_group(applicationName=app, deploymentGroupName=accepted)[
        "deploymentGroupInfo"]
    assert [g["name"] for g in info["autoScalingGroups"]] == [first], (
        f"accepted group names {info['autoScalingGroups']!r}")
    hooks = _until(lambda: _hooks(autoscaling, first), lambda h: len(h) == 1,
                   "one launch hook on the copied group")
    assert [g["hook"] for g in info["autoScalingGroups"]] == hooks, (
        f"deployment group records {info['autoScalingGroups']!r}, the group holds {hooks!r}")
    # The neighbour's hook has landed, so a hook the refused attempt placed would show by now.
    after = {"first": _hooks(autoscaling, first), "second": _hooks(autoscaling, second)}
    assert after == {"first": hooks, "second": []}, (
        f"hooks once the accepted group's hook landed: {after!r}; expected only {hooks!r} on the "
        f"named group")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
