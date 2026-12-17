"""deployment-group-auto-scaling-hook-without-put-lifecycle-hook-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deployment-group-auto-scaling-hook-without-put-lifecycle-hook-rejected"
GROUP = "overly-permissive"
SERVICES = ["autoscaling", "codedeploy", "ec2"]

_TAG = {"Key": "sim2real", "Value": "codedeploy-launch-hook"}
_AMI_PARAM = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"
_INSTANCE_TYPE = "t3.micro"

_TRUST = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Principal": {"Service": "codedeploy.amazonaws.com"},
        "Action": "sts:AssumeRole",
    }],
}
# Everything CodeDeploy needs to manage an EC2 deployment group's Auto Scaling hooks except
# installing one.
_BASE_ACTIONS = [
    "autoscaling:CompleteLifecycleAction",
    "autoscaling:DeleteLifecycleHook",
    "autoscaling:DescribeAutoScalingGroups",
    "autoscaling:DescribeAutoScalingInstances",
    "autoscaling:DescribeLifecycleHooks",
    "autoscaling:RecordLifecycleActionHeartbeat",
    "ec2:DescribeInstances",
    "ec2:DescribeInstanceStatus",
    "tag:GetResources",
]


def _policy(actions: list[str]) -> str:
    return json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": actions, "Resource": "*"}],
    })


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises; only ``not_found`` means gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _until(read, done, what: str, budget_s: float):
    """Poll ``read()`` until ``done(value)``; raise naming the last value on timeout."""
    deadline = time.monotonic() + max(budget_s, 10.0)
    delay = 1.0
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} did not hold within {budget_s:.0f}s; last read {value!r}")
        time.sleep(delay)
        delay = min(delay * 1.5, 2.0)


def _hooks(asg, group: str) -> list[dict]:
    return asg.describe_lifecycle_hooks(AutoScalingGroupName=group)["LifecycleHooks"]


def _delete_role(iam, role: str) -> None:
    for name in iam.list_role_policies(RoleName=role)["PolicyNames"]:
        iam.delete_role_policy(RoleName=role, PolicyName=name)
    iam.delete_role(RoleName=role)


def _delete_asg(asg, group: str, budget_s: float) -> None:
    asg.delete_auto_scaling_group(AutoScalingGroupName=group, ForceDelete=True)
    _until(
        lambda: asg.describe_auto_scaling_groups(AutoScalingGroupNames=[group])["AutoScalingGroups"],
        lambda groups: not groups,
        f"deletion of Auto Scaling group {group}",
        budget_s,
    )


def _network(ctx, ec2) -> str:
    """A VPC and one subnet of the check's own, in a zone that offers the launch template's type."""
    spec = [{"ResourceType": "vpc", "Tags": [_TAG]}]
    vpc = ec2.create_vpc(CidrBlock="10.77.0.0/16", TagSpecifications=spec)["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_vpc(VpcId=vpc), "InvalidVpcID.NotFound"))
    assert re.fullmatch(r"vpc-[0-9a-f]{8,17}", vpc), f"CreateVpc returned id {vpc!r}"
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
    assert zones, f"no available zone offers {_INSTANCE_TYPE}; offerings were {sorted(offered)!r}"
    subnet = ec2.create_subnet(
        VpcId=vpc, CidrBlock="10.77.1.0/24", AvailabilityZone=zones[0],
        TagSpecifications=[{"ResourceType": "subnet", "Tags": [_TAG]}],
    )["Subnet"]["SubnetId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_subnet(SubnetId=subnet), "InvalidSubnetID.NotFound"))
    assert re.fullmatch(r"subnet-[0-9a-f]{8,17}", subnet), f"CreateSubnet returned id {subnet!r}"
    return subnet


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """An EC2 deployment group naming an Auto Scaling group is refused while its service role cannot
    put lifecycle hooks; once it can, CodeDeploy installs its launch hook and removes it on delete.

    Reference: https://docs.aws.amazon.com/codedeploy/latest/userguide/integrations-aws-auto-scaling.html
    """
    cd = ctx.client("codedeploy")
    asg = ctx.client("autoscaling")
    ec2 = ctx.client("ec2")
    iam = ctx.client("iam")
    ssm = ctx.client("ssm")

    role = ctx.unique_name("sim2real-xsvc-cdhook-role-")
    created = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(_TRUST),
        Tags=[_TAG],
    )["Role"]
    ctx.on_cleanup(_teardown(lambda: _delete_role(iam, role), "NoSuchEntity"))
    role_arn = created["Arn"]
    assert re.fullmatch(rf"arn:aws[a-z-]*:iam::{ctx.account}:role/{re.escape(role)}", role_arn), (
        f"CreateRole returned ARN {role_arn!r}"
    )
    iam.put_role_policy(RoleName=role, PolicyName="hook-reads", PolicyDocument=_policy(_BASE_ACTIONS))

    subnet = _network(ctx, ec2)
    image = ssm.get_parameter(Name=_AMI_PARAM)["Parameter"]["Value"]
    assert re.fullmatch(r"ami-[0-9a-f]{8,17}", image), f"{_AMI_PARAM} holds {image!r}"
    template_name = ctx.unique_name("sim2real-xsvc-cdhook-lt-")
    template = ec2.create_launch_template(
        LaunchTemplateName=template_name,
        LaunchTemplateData={"ImageId": image, "InstanceType": _INSTANCE_TYPE},
        TagSpecifications=[{"ResourceType": "launch-template", "Tags": [_TAG]}],
    )["LaunchTemplate"]["LaunchTemplateId"]
    ctx.on_cleanup(_teardown(
        lambda: ec2.delete_launch_template(LaunchTemplateId=template),
        "InvalidLaunchTemplateId.NotFound",
    ))
    assert re.fullmatch(r"lt-[0-9a-f]{17}", template), f"CreateLaunchTemplate returned {template!r}"

    group = ctx.unique_name("sim2real-xsvc-cdhook-asg-")
    asg.create_auto_scaling_group(
        AutoScalingGroupName=group,
        LaunchTemplate={"LaunchTemplateId": template, "Version": "$Latest"},
        MinSize=0, MaxSize=0, DesiredCapacity=0,
        VPCZoneIdentifier=subnet,
        Tags=[{**_TAG, "PropagateAtLaunch": True}],
    )
    ctx.on_cleanup(lambda: _delete_asg(asg, group, min(120.0, (ctx.time_left() or 900.0))))
    assert _hooks(asg, group) == [], "a new Auto Scaling group already carries lifecycle hooks"

    app = ctx.unique_name("sim2real-xsvc-cdhook-app-")
    cd.create_application(applicationName=app, computePlatform="Server", tags=[
        {"Key": _TAG["Key"], "Value": _TAG["Value"]}])
    ctx.on_cleanup(_teardown(
        lambda: cd.delete_application(applicationName=app), "ApplicationDoesNotExistException"
    ))

    dg = ctx.unique_name("sim2real-xsvc-cdhook-dg-")
    request = {
        "applicationName": app,
        "deploymentGroupName": dg,
        "serviceRoleArn": role_arn,
        "autoScalingGroups": [group],
        "deploymentStyle": {
            "deploymentType": "IN_PLACE", "deploymentOption": "WITHOUT_TRAFFIC_CONTROL",
        },
    }

    # The role and its policy propagate before CodeDeploy can assume it; wait for the refusal that
    # names the one missing action.
    def denied(code: str, message: str) -> bool:
        return code == "InvalidRoleException" and "autoscaling:PutLifecycleHook" in message

    refused = None
    for attempt in range(10):
        refused = _refusal(lambda: cd.create_deployment_group(**request))
        if denied(*refused):
            break
        time.sleep(min(2.0 * 2 ** attempt, 20.0))
    assert denied(*refused), (
        f"refusal without PutLifecycleHook was {refused!r}, expected InvalidRoleException "
        "naming autoscaling:PutLifecycleHook"
    )
    assert role_arn in refused[1], f"the refusal does not name the service role: {refused[1]!r}"

    assert _hooks(asg, group) == [], (
        f"the refused deployment group left hooks behind: {_hooks(asg, group)!r}"
    )
    code, message = _refusal(
        lambda: cd.get_deployment_group(applicationName=app, deploymentGroupName=dg)
    )
    assert code == "DeploymentGroupDoesNotExistException", (
        f"GetDeploymentGroup after the refused create refused with {code!r}: {message!r}"
    )
    assert message == f"No Deployment Group found for name: {dg}", (
        f"GetDeploymentGroup after the refused create refused with message {message!r}"
    )

    iam.put_role_policy(
        RoleName=role, PolicyName="hook-install",
        PolicyDocument=_policy(["autoscaling:PutLifecycleHook"]),
    )
    created_dg = None
    for attempt in range(10):
        try:
            created_dg = cd.create_deployment_group(**request)
            break
        except ClientError as exc:
            got = (exc.response["Error"]["Code"], exc.response["Error"].get("Message", ""))
            if not denied(*got) or attempt == 9:
                raise
        time.sleep(min(2.0 * 2 ** attempt, 20.0))
    ctx.on_cleanup(_teardown(
        lambda: cd.delete_deployment_group(applicationName=app, deploymentGroupName=dg),
        "ApplicationDoesNotExistException",
    ))
    dg_id = created_dg["deploymentGroupId"]
    assert re.fullmatch(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", dg_id), (
        f"CreateDeploymentGroup returned id {dg_id!r}"
    )

    installed = _until(lambda: _hooks(asg, group), bool, "the launch hook on the group", 60.0)
    assert len(installed) == 1, f"expected one lifecycle hook, found {installed!r}"
    hook = installed[0]
    stem = "CodeDeploy-managed-automatic-launch-deployment-hook-" + dg.replace("-", "")
    assert re.fullmatch(
        re.escape(stem) + r"-[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}",
        hook["LifecycleHookName"],
    ), f"hook name {hook['LifecycleHookName']!r} does not follow {stem!r}-<uuid>"
    shape = {k: hook.get(k) for k in (
        "AutoScalingGroupName", "LifecycleTransition", "HeartbeatTimeout", "DefaultResult")}
    assert shape == {
        "AutoScalingGroupName": group,
        "LifecycleTransition": "autoscaling:EC2_INSTANCE_LAUNCHING",
        "HeartbeatTimeout": 600,
        "DefaultResult": "ABANDON",
    }, f"launch hook settings were {shape!r}"
    target = hook.get("NotificationTargetARN", "")
    assert re.fullmatch(rf"arn:aws[a-z-]*:sqs:{re.escape(ctx.region)}:\d{{12}}:\S+", target), (
        f"launch hook notifies {target!r}, not a queue in {ctx.region}"
    )

    info = cd.get_deployment_group(applicationName=app, deploymentGroupName=dg)["deploymentGroupInfo"]
    assert info["deploymentGroupId"] == dg_id, (
        f"GetDeploymentGroup id {info['deploymentGroupId']!r} differs from the created id"
    )
    assert info["autoScalingGroups"] == [
        {"name": group, "hook": hook["LifecycleHookName"]}
    ], f"GetDeploymentGroup lists Auto Scaling groups {info['autoScalingGroups']!r}"

    deleted = cd.delete_deployment_group(applicationName=app, deploymentGroupName=dg)
    assert deleted["hooksNotCleanedUp"] == [], (
        f"DeleteDeploymentGroup reported hooks it did not remove: {deleted['hooksNotCleanedUp']!r}"
    )
    _until(lambda: _hooks(asg, group), lambda hooks: hooks == [],
           "removal of the launch hook after DeleteDeploymentGroup", 60.0)
    code, message = _refusal(
        lambda: cd.get_deployment_group(applicationName=app, deploymentGroupName=dg)
    )
    assert code == "DeploymentGroupDoesNotExistException", (
        f"GetDeploymentGroup after delete refused with {code!r}: {message!r}"
    )
    assert message == f"No Deployment Group found for name: {dg}", (
        f"GetDeploymentGroup after delete refused with message {message!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
