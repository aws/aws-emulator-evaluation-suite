"""update-deployment-group-auto-scaling-list-moves-and-removes-launch-hook."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'update-deployment-group-auto-scaling-list-moves-and-removes-launch-hook'
GROUP = 'auto-scaling'
SERVICES = ['codedeploy']

_INSTANCE_TYPE = "t3.micro"
_AMI = "resolve:ssm:/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"
_LAUNCHING = "autoscaling:EC2_INSTANCE_LAUNCHING"
_TAG = {"Key": "sim2real", "Value": "codedeploy-asg-hook"}

_TRUST = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Principal": {"Service": "codedeploy.amazonaws.com"},
        "Action": "sts:AssumeRole",
    }],
}
_ROLE_POLICY = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Action": [
            "autoscaling:CompleteLifecycleAction",
            "autoscaling:DeleteLifecycleHook",
            "autoscaling:DescribeAutoScalingGroups",
            "autoscaling:DescribeAutoScalingInstances",
            "autoscaling:DescribeLifecycleHooks",
            "autoscaling:PutLifecycleHook",
            "autoscaling:RecordLifecycleActionHeartbeat",
            "autoscaling:CreateOrUpdateTags",
            "ec2:DescribeInstances",
            "ec2:DescribeInstanceStatus",
            "tag:GetResources",
        ],
        "Resource": "*",
    }],
}


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _until(read, what: str, budget_s: float = 120.0):
    """Poll ``read()`` until it returns something truthy; raise naming ``what`` on timeout."""
    deadline = time.monotonic() + budget_s
    while True:
        got = read()
        if got:
            return got
        if time.monotonic() > deadline:
            raise AssertionError(f"timed out after {budget_s}s waiting for {what}")
        time.sleep(2)


def _service_role(ctx) -> str:
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-cd-asg-role-")[:64]
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(_TRUST), Tags=[_TAG]
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    iam.put_role_policy(RoleName=name, PolicyName="lifecycle-hooks",
                        PolicyDocument=json.dumps(_ROLE_POLICY))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=name, PolicyName="lifecycle-hooks"),
        "NoSuchEntity",
    ))
    return arn


def _subnet(ctx) -> str:
    ec2 = ctx.client("ec2")
    offered = {o["Location"] for o in ec2.describe_instance_type_offerings(
        LocationType="availability-zone",
        Filters=[{"Name": "instance-type", "Values": [_INSTANCE_TYPE]}],
    )["InstanceTypeOfferings"]}
    zones = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]}])["AvailabilityZones"]
        if z["ZoneName"] in offered)
    assert zones, f"no available zone offers {_INSTANCE_TYPE}; offerings: {sorted(offered)!r}"
    spec = lambda kind: [{"ResourceType": kind, "Tags": [  # noqa: E731
        _TAG, {"Key": "Name", "Value": ctx.unique_name("sim2real-cd-asg-")}]}]
    vpc = ec2.create_vpc(CidrBlock="10.71.0.0/16", TagSpecifications=spec("vpc"))["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_vpc(VpcId=vpc), "InvalidVpcID.NotFound"))
    subnet = ec2.create_subnet(VpcId=vpc, CidrBlock="10.71.1.0/24", AvailabilityZone=zones[0],
                               TagSpecifications=spec("subnet"))["Subnet"]["SubnetId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_subnet(SubnetId=subnet),
                             "InvalidSubnetID.NotFound"))
    return subnet


def _launch_template(ctx) -> str:
    ec2 = ctx.client("ec2")
    name = ctx.unique_name("sim2real-cd-asg-lt-")
    ec2.create_launch_template(
        LaunchTemplateName=name,
        LaunchTemplateData={"ImageId": _AMI, "InstanceType": _INSTANCE_TYPE},
        TagSpecifications=[{"ResourceType": "launch-template", "Tags": [_TAG]}],
    )
    ctx.on_cleanup(_teardown(
        lambda: ec2.delete_launch_template(LaunchTemplateName=name),
        "InvalidLaunchTemplateName.NotFoundException",
    ))
    return name


def _delete_group(asg, name: str) -> None:
    """Force-delete an Auto Scaling group and wait until it no longer describes."""
    try:
        asg.delete_auto_scaling_group(AutoScalingGroupName=name, ForceDelete=True)
    except ClientError as exc:
        if "not found" not in exc.response["Error"].get("Message", "").lower():
            raise
    _until(lambda: not asg.describe_auto_scaling_groups(
        AutoScalingGroupNames=[name])["AutoScalingGroups"], f"Auto Scaling group {name} to go",
        budget_s=300.0)


def _empty_group(ctx, template: str, subnet: str) -> str:
    """An Auto Scaling group that holds no instances: min, max and desired are all zero."""
    asg = ctx.client("autoscaling")
    name = ctx.unique_name("sim2real-cd-asg-")
    asg.create_auto_scaling_group(
        AutoScalingGroupName=name, MinSize=0, MaxSize=0, DesiredCapacity=0,
        LaunchTemplate={"LaunchTemplateName": template, "Version": "$Latest"},
        VPCZoneIdentifier=subnet,
        Tags=[{**_TAG, "PropagateAtLaunch": True}],
    )
    ctx.on_cleanup(lambda: _delete_group(asg, name))
    return name


def _hooks(asg, group: str) -> dict:
    """Lifecycle hooks on ``group``, name to transition."""
    found = asg.describe_lifecycle_hooks(AutoScalingGroupName=group)["LifecycleHooks"]
    return {h["LifecycleHookName"]: h["LifecycleTransition"] for h in found}


def _create_group_with_role_retry(cd, **kwargs) -> None:
    """CreateDeploymentGroup, retried while a role created moments ago is not yet assumable."""
    for attempt in range(8):
        try:
            cd.create_deployment_group(**kwargs)
            return
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidRoleException" or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 15))


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Replacing a deployment group's Auto Scaling list moves CodeDeploy's launch hook to the new group,
    and an empty list removes it, so each Auto Scaling group carries a hook only while it is listed.

    Reference: https://docs.aws.amazon.com/codedeploy/latest/userguide/integrations-aws-auto-scaling.html
    """
    cd = ctx.client("codedeploy")
    asg = ctx.client("autoscaling")

    role_arn = _service_role(ctx)
    subnet = _subnet(ctx)
    template = _launch_template(ctx)
    first = _empty_group(ctx, template, subnet)
    second = _empty_group(ctx, template, subnet)

    app = ctx.unique_name("sim2real-cd-asg-app-")
    cd.create_application(applicationName=app, computePlatform="Server",
                          tags=[{"Key": "sim2real", "Value": "codedeploy-asg-hook"}])
    ctx.on_cleanup(_teardown(lambda: cd.delete_application(applicationName=app),
                             "ApplicationDoesNotExistException"))
    dg = ctx.unique_name("sim2real-cd-asg-dg-")
    _create_group_with_role_retry(
        cd, applicationName=app, deploymentGroupName=dg, serviceRoleArn=role_arn,
        autoScalingGroups=[first],
        deploymentStyle={"deploymentType": "IN_PLACE", "deploymentOption": "WITHOUT_TRAFFIC_CONTROL"},
    )
    ctx.on_cleanup(_teardown(
        lambda: cd.delete_deployment_group(applicationName=app, deploymentGroupName=dg),
        "DeploymentGroupDoesNotExistException", "ApplicationDoesNotExistException",
    ))

    listed = cd.get_deployment_group(applicationName=app, deploymentGroupName=dg)[
        "deploymentGroupInfo"]["autoScalingGroups"]
    assert [g["name"] for g in listed] == [first], f"deployment group lists {listed!r}"
    first_hook = listed[0].get("hook")
    assert isinstance(first_hook, str) and first_hook, f"no launch hook recorded: {listed!r}"
    on_first = _hooks(asg, first)
    assert on_first.get(first_hook) == _LAUNCHING, (
        f"the recorded hook is not a launch hook on its Auto Scaling group: {on_first!r}"
    )
    assert _hooks(asg, second) == {}, "a group not yet listed already carries a hook"

    moved = cd.update_deployment_group(applicationName=app, currentDeploymentGroupName=dg,
                                       autoScalingGroups=[second])
    assert moved.get("hooksNotCleanedUp", []) == [], f"hooks left behind: {moved!r}"
    listed = cd.get_deployment_group(applicationName=app, deploymentGroupName=dg)[
        "deploymentGroupInfo"]["autoScalingGroups"]
    assert [g["name"] for g in listed] == [second], f"after the swap the group lists {listed!r}"
    second_hook = listed[0].get("hook")
    assert isinstance(second_hook, str) and second_hook, f"no launch hook recorded: {listed!r}"
    on_second = _hooks(asg, second)
    assert on_second.get(second_hook) == _LAUNCHING, (
        f"the newly listed group does not carry the recorded launch hook: {on_second!r}"
    )
    left = _hooks(asg, first)
    assert first_hook not in left, f"the removed group still carries its launch hook: {left!r}"

    cleared = cd.update_deployment_group(applicationName=app, currentDeploymentGroupName=dg,
                                         autoScalingGroups=[])
    assert cleared.get("hooksNotCleanedUp", []) == [], f"hooks left behind: {cleared!r}"
    info = cd.get_deployment_group(applicationName=app, deploymentGroupName=dg)["deploymentGroupInfo"]
    assert info.get("autoScalingGroups") == [], (
        f"an empty list left the group listing {info.get('autoScalingGroups')!r}"
    )
    left = _hooks(asg, second)
    assert second_hook not in left, f"the cleared group still carries its launch hook: {left!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
