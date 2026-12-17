"""update-deployment-group-missing-asg-rejected-and-launch-hook-kept."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'update-deployment-group-missing-asg-rejected-and-launch-hook-kept'
GROUP = 'auto-scaling'
SERVICES = ['codedeploy']

_SIZE = "t3.micro"
_IMAGE = "resolve:ssm:/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"
_LAUNCH = "autoscaling:EC2_INSTANCE_LAUNCHING"
_LABEL = {"Key": "sim2real", "Value": "codedeploy-asg-missing"}
_DEPLOYER_GRANTS = [{
    "Effect": "Allow",
    "Action": [
        "autoscaling:DescribeAutoScalingGroups",
        "autoscaling:DescribeAutoScalingInstances",
        "autoscaling:DescribeLifecycleHooks",
        "autoscaling:PutLifecycleHook",
        "autoscaling:DeleteLifecycleHook",
        "autoscaling:CompleteLifecycleAction",
        "autoscaling:RecordLifecycleActionHeartbeat",
        "autoscaling:CreateOrUpdateTags",
        "ec2:DescribeInstances",
        "ec2:DescribeInstanceStatus",
        "tag:GetResources",
    ],
    "Resource": "*",
}]


def _teardown(undo, *gone_codes: str):
    """Run ``undo()``; only the codes in ``gone_codes`` count as already deleted."""

    def runner() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise

    return runner


def _wait_for(probe, describe: str, limit_s: float = 180.0):
    """Return ``probe()``'s first truthy answer, raising once ``limit_s`` has passed."""
    stop_at = time.monotonic() + limit_s
    while True:
        answer = probe()
        if answer:
            return answer
        if time.monotonic() > stop_at:
            raise AssertionError(f"{describe} did not happen within {limit_s}s")
        time.sleep(2)


def _network(ctx, ec2) -> str:
    """A subnet of the check's own VPC, in a zone that is available and offers the size."""
    offered = {o["Location"] for o in ec2.describe_instance_type_offerings(
        LocationType="availability-zone",
        Filters=[{"Name": "instance-type", "Values": [_SIZE]}])["InstanceTypeOfferings"]}
    zones = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]}])["AvailabilityZones"]
        if z["ZoneName"] in offered)
    assert zones, f"no available zone offers {_SIZE}: offerings were {sorted(offered)!r}"
    named = ctx.unique_name("sim2real-cdma-net-")

    def labels(kind):
        return [{"ResourceType": kind, "Tags": [_LABEL, {"Key": "Name", "Value": named}]}]

    vpc_id = ec2.create_vpc(CidrBlock="10.85.0.0/16",
                            TagSpecifications=labels("vpc"))["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_vpc(VpcId=vpc_id), "InvalidVpcID.NotFound"))
    subnet_id = ec2.create_subnet(VpcId=vpc_id, CidrBlock="10.85.8.0/24",
                                  AvailabilityZone=zones[0],
                                  TagSpecifications=labels("subnet"))["Subnet"]["SubnetId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_subnet(SubnetId=subnet_id),
                             "InvalidSubnetID.NotFound"))
    return subnet_id


def _template(ctx, ec2) -> str:
    name = ctx.unique_name("sim2real-cdma-lt-")
    ec2.create_launch_template(
        LaunchTemplateName=name, LaunchTemplateData={"ImageId": _IMAGE, "InstanceType": _SIZE},
        TagSpecifications=[{"ResourceType": "launch-template", "Tags": [_LABEL]}])
    ctx.on_cleanup(_teardown(lambda: ec2.delete_launch_template(LaunchTemplateName=name),
                             "InvalidLaunchTemplateName.NotFoundException"))
    return name


def _described(asg, name: str) -> list:
    return asg.describe_auto_scaling_groups(AutoScalingGroupNames=[name])["AutoScalingGroups"]


def _remove_scaling_group(asg, name: str) -> None:
    """Force-delete the group when it still describes, then wait until it no longer does."""
    if _described(asg, name):
        asg.delete_auto_scaling_group(AutoScalingGroupName=name, ForceDelete=True)
    _wait_for(lambda: not _described(asg, name), f"Auto Scaling group {name} to be deleted",
              limit_s=300.0)


def _scaling_group(ctx, asg, template: str, subnet_id: str) -> str:
    """An Auto Scaling group pinned at zero instances."""
    name = ctx.unique_name("sim2real-cdma-asg-")
    asg.create_auto_scaling_group(
        AutoScalingGroupName=name, MinSize=0, MaxSize=0, DesiredCapacity=0,
        LaunchTemplate={"LaunchTemplateName": template, "Version": "$Latest"},
        VPCZoneIdentifier=subnet_id, Tags=[{**_LABEL, "PropagateAtLaunch": True}])
    ctx.on_cleanup(lambda: _remove_scaling_group(asg, name))
    return name


def _deployer(ctx, iam) -> str:
    name = ctx.unique_name("sim2real-cdma-role-")[:64]
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "codedeploy.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[_LABEL])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    iam.put_role_policy(RoleName=name, PolicyName="asg-hooks", PolicyDocument=json.dumps(
        {"Version": "2012-10-17", "Statement": _DEPLOYER_GRANTS}))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=name, PolicyName="asg-hooks"), "NoSuchEntity"))
    return arn


def _launch_hooks(asg, group: str) -> set:
    found = asg.describe_lifecycle_hooks(AutoScalingGroupName=group)["LifecycleHooks"]
    return {h["LifecycleHookName"] for h in found if h["LifecycleTransition"] == _LAUNCH}


def _recorded(cd, app: str, group: str) -> list:
    info = cd.get_deployment_group(applicationName=app, deploymentGroupName=group)
    return info["deploymentGroupInfo"]["autoScalingGroups"]


def _refusal(call) -> tuple:
    """``(code, message)`` of the error ``call`` raises; a success raises instead."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the update was accepted: {answer!r}")


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """An update listing a missing Auto Scaling group beside the attached one is refused with
    InvalidAutoScalingGroupException; the attached group keeps its recorded launch hook.

    Reference: https://docs.aws.amazon.com/codedeploy/latest/APIReference/API_UpdateDeploymentGroup.html
    """
    ec2 = ctx.client("ec2")
    asg = ctx.client("autoscaling")
    iam = ctx.client("iam")
    cd = ctx.client("codedeploy")

    subnet_id = _network(ctx, ec2)
    template = _template(ctx, ec2)
    scaling = _scaling_group(ctx, asg, template, subnet_id)
    missing = ctx.unique_name("sim2real-cdma-absent-")
    role_arn = _deployer(ctx, iam)

    app = ctx.unique_name("sim2real-cdma-app-")
    cd.create_application(applicationName=app, computePlatform="Server", tags=[_LABEL])
    ctx.on_cleanup(_teardown(lambda: cd.delete_application(applicationName=app),
                             "ApplicationDoesNotExistException"))
    group = ctx.unique_name("sim2real-cdma-dg-")
    for attempt in range(10):
        try:
            cd.create_deployment_group(applicationName=app, deploymentGroupName=group,
                                       serviceRoleArn=role_arn, autoScalingGroups=[scaling],
                                       tags=[_LABEL])
            break
        except ClientError as exc:
            # CodeDeploy refuses a service role it cannot assume yet.
            if exc.response["Error"]["Code"] != "InvalidRoleException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    ctx.on_cleanup(_teardown(
        lambda: cd.delete_deployment_group(applicationName=app, deploymentGroupName=group),
        "DeploymentGroupDoesNotExistException", "ApplicationDoesNotExistException"))

    entries = _recorded(cd, app, group)
    assert [e["name"] for e in entries] == [scaling], f"the group records {entries!r}"
    installed = entries[0].get("hook")
    assert isinstance(installed, str) and installed, f"no launch hook recorded: {entries!r}"
    _wait_for(lambda: installed in _launch_hooks(asg, scaling), "the recorded launch hook")

    got = _refusal(lambda: cd.update_deployment_group(
        applicationName=app, currentDeploymentGroupName=group,
        autoScalingGroups=[scaling, missing]))
    assert got == ("InvalidAutoScalingGroupException",
                   f"AutoScaling Groups do not exist: {missing}"), (
        f"listing a missing Auto Scaling group answered {got!r}")

    after = _recorded(cd, app, group)
    assert [(e["name"], e.get("hook")) for e in after] == [(scaling, installed)], (
        f"the refused update changed the recorded groups to {[e['name'] for e in after]!r}")
    hooks = _launch_hooks(asg, scaling)
    assert hooks == {installed}, (
        f"after the refusal the attached group carries {len(hooks)} launch hooks, expected its one")

    answer = cd.update_deployment_group(applicationName=app, currentDeploymentGroupName=group,
                                        autoScalingGroups=[scaling])
    assert answer.get("hooksNotCleanedUp", []) == [], (
        f"the accepted update reported hooks it could not remove: {answer['hooksNotCleanedUp']!r}")
    kept = _recorded(cd, app, group)
    assert [e["name"] for e in kept] == [scaling], f"the accepted update records {kept!r}"
    current = kept[0].get("hook")
    assert isinstance(current, str) and current, f"no launch hook recorded: {kept!r}"
    _wait_for(lambda: _launch_hooks(asg, scaling) == {current},
              "the attached group to carry exactly its recorded launch hook")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
