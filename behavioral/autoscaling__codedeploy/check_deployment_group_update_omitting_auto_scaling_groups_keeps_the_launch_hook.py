"""deployment-group-update-omitting-auto-scaling-groups-keeps-the-launch-hook."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deployment-group-update-omitting-auto-scaling-groups-keeps-the-launch-hook"
GROUP = "cross-service"
SERVICES = ["autoscaling", "codedeploy"]

_TAG = [{"Key": "sim2real", "Value": CHECK}]
_AMI_PARAM = "resolve:ssm:/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"
_TRUST = {
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Principal": {"Service": "codedeploy.amazonaws.com"},
        "Action": "sts:AssumeRole",
    }],
}
_HOOK_ACTIONS = [
    "autoscaling:CompleteLifecycleAction",
    "autoscaling:DeleteLifecycleHook",
    "autoscaling:DescribeAutoScalingGroups",
    "autoscaling:DescribeLifecycleHooks",
    "autoscaling:PutLifecycleHook",
    "autoscaling:RecordLifecycleActionHeartbeat",
    "ec2:DescribeInstances",
    "ec2:DescribeInstanceStatus",
    "tag:GetResources",
]


def _gone_ok(undo, *not_found: str):
    """Cleanup wrapper: only the resource's own not-found codes count as already deleted."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _wait_for(fn, ok, *, what: str, budget_s: float = 120.0, pause_s: float = 2.0):
    """Read ``fn()`` until ``ok(value)``; raise naming the last value when the budget runs out."""
    deadline = time.monotonic() + budget_s
    while True:
        value = fn()
        if ok(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what}: still {value!r} after {budget_s:.0f}s")
        time.sleep(pause_s)


def _subnet(ctx) -> str:
    """A tagged VPC and one subnet in an available zone, both removed at the end."""
    ec2 = ctx.client("ec2")
    tag_spec = lambda kind: [{"ResourceType": kind, "Tags": _TAG}]  # noqa: E731
    vpc = ec2.create_vpc(CidrBlock="10.61.0.0/16", TagSpecifications=tag_spec("vpc"))["Vpc"]["VpcId"]
    ctx.on_cleanup(_gone_ok(lambda: ec2.delete_vpc(VpcId=vpc), "InvalidVpcID.NotFound"))
    zones = sorted(
        z["ZoneName"]
        for z in ec2.describe_availability_zones(
            Filters=[{"Name": "state", "Values": ["available"]}]
        )["AvailabilityZones"]
        if z.get("ZoneType", "availability-zone") == "availability-zone"
    )
    assert zones, "the region reports no available availability zone"
    subnet = ec2.create_subnet(
        VpcId=vpc, CidrBlock="10.61.1.0/24", AvailabilityZone=zones[0],
        TagSpecifications=tag_spec("subnet"),
    )["Subnet"]["SubnetId"]
    ctx.on_cleanup(_gone_ok(lambda: ec2.delete_subnet(SubnetId=subnet), "InvalidSubnetID.NotFound"))
    return subnet


def _empty_group(ctx, subnet: str) -> str:
    """An Auto Scaling group held at zero capacity on a launch template of its own."""
    ec2 = ctx.client("ec2")
    asg = ctx.client("autoscaling")
    template = ctx.unique_name("sim2real-xsvc-lt-")
    ec2.create_launch_template(
        LaunchTemplateName=template,
        LaunchTemplateData={"ImageId": _AMI_PARAM, "InstanceType": "t3.micro"},
        TagSpecifications=[{"ResourceType": "launch-template", "Tags": _TAG}],
    )
    ctx.on_cleanup(_gone_ok(
        lambda: ec2.delete_launch_template(LaunchTemplateName=template),
        "InvalidLaunchTemplateName.NotFoundException",
    ))
    name = ctx.unique_name("sim2real-xsvc-asg-")
    asg.create_auto_scaling_group(
        AutoScalingGroupName=name,
        LaunchTemplate={"LaunchTemplateName": template, "Version": "$Latest"},
        MinSize=0, MaxSize=1, DesiredCapacity=0,
        VPCZoneIdentifier=subnet,
        Tags=[{"Key": "sim2real", "Value": CHECK, "PropagateAtLaunch": True}],
    )

    def _delete_group() -> None:
        try:
            asg.delete_auto_scaling_group(AutoScalingGroupName=name, ForceDelete=True)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ValidationError":
                raise
        _wait_for(
            lambda: asg.describe_auto_scaling_groups(AutoScalingGroupNames=[name])[
                "AutoScalingGroups"],
            lambda groups: not groups,
            what=f"group {name} deletion", budget_s=180,
        )

    ctx.on_cleanup(_delete_group)
    return name


def _service_role(ctx) -> str:
    """A role CodeDeploy may assume, with an inline policy for managing lifecycle hooks."""
    iam = ctx.client("iam")
    role = ctx.unique_name("sim2real-xsvc-cd-")
    arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(_TRUST), Tags=_TAG
    )["Role"]["Arn"]
    ctx.on_cleanup(_gone_ok(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    iam.put_role_policy(
        RoleName=role, PolicyName="hooks",
        PolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Action": _HOOK_ACTIONS, "Resource": "*"}],
        }),
    )
    ctx.on_cleanup(_gone_ok(
        lambda: iam.delete_role_policy(RoleName=role, PolicyName="hooks"), "NoSuchEntity"
    ))
    return arn


def _create_group_with_retry(cd, **kwargs) -> None:
    """CreateDeploymentGroup, retried while a just-created role has not yet propagated."""
    for attempt in range(10):
        try:
            cd.create_deployment_group(**kwargs)
            return
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidRoleException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 15))


def _codedeploy_hooks(asg, group: str) -> dict:
    """{hook name: transition} for every lifecycle hook on ``group``."""
    hooks = asg.describe_lifecycle_hooks(AutoScalingGroupName=group)["LifecycleHooks"]
    return {h["LifecycleHookName"]: h["LifecycleTransition"] for h in hooks}


def _launch_hook_name(entry: dict, dg: str) -> str:
    """The hook CodeDeploy records for a group: its managed launch-hook prefix, the deployment
    group's name without separators, then a UUID."""
    hook = entry.get("hook")
    pattern = (
        r"CodeDeploy-managed-automatic-launch-deployment-hook-"
        + re.escape(re.sub(r"[^A-Za-z0-9]", "", dg))
        + r"-[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"
    )
    assert isinstance(hook, str) and re.fullmatch(pattern, hook), (
        f"the recorded hook name should be CodeDeploy's managed launch hook for {dg}: {hook!r}"
    )
    return hook


def _holds_steady(fn, expected, *, what: str, window_s: float = 30.0, pause_s: float = 5.0) -> None:
    """Read ``fn()`` through a bounded window and fail on the first read that differs from ``expected``."""
    deadline = time.monotonic() + window_s
    while True:
        value = fn()
        assert value == expected, f"{what}: changed from {expected!r} to {value!r}"
        if time.monotonic() > deadline:
            return
        time.sleep(pause_s)


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """An UpdateDeploymentGroup that leaves autoScalingGroups unset keeps the group registered:
    the deployment group still records the same launch hook, and the Auto Scaling group still holds it.

    Reference: https://docs.aws.amazon.com/codedeploy/latest/APIReference/API_UpdateDeploymentGroup.html
    """
    asg = ctx.client("autoscaling")
    cd = ctx.client("codedeploy")

    subnet = _subnet(ctx)
    group = _empty_group(ctx, subnet)
    role_arn = _service_role(ctx)

    app = ctx.unique_name("sim2real-xsvc-app-")
    cd.create_application(applicationName=app, computePlatform="Server",
                          tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_gone_ok(lambda: cd.delete_application(applicationName=app),
                            "ApplicationDoesNotExistException"))
    dg = ctx.unique_name("sim2real-xsvc-dg-")
    _create_group_with_retry(
        cd, applicationName=app, deploymentGroupName=dg, serviceRoleArn=role_arn,
        autoScalingGroups=[group], tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_gone_ok(
        lambda: cd.delete_deployment_group(applicationName=app, deploymentGroupName=dg),
        "DeploymentGroupDoesNotExistException", "ApplicationDoesNotExistException",
    ))

    before = cd.get_deployment_group(applicationName=app, deploymentGroupName=dg)[
        "deploymentGroupInfo"]
    recorded = before["autoScalingGroups"]
    assert [g["name"] for g in recorded] == [group], (
        f"the new deployment group records groups {recorded!r}, expected only the one it named"
    )
    hook = _launch_hook_name(recorded[0], dg)
    installed = _wait_for(
        lambda: _codedeploy_hooks(asg, group), lambda h: hook in h,
        what="the recorded launch hook on the Auto Scaling group",
    )
    assert installed[hook] == "autoscaling:EC2_INSTANCE_LAUNCHING", (
        f"the recorded hook watches {installed[hook]!r}, expected the instance-launching transition"
    )

    filters = [{"Key": "sim2real", "Value": "tagged-target", "Type": "KEY_AND_VALUE"}]
    resp = cd.update_deployment_group(
        applicationName=app, currentDeploymentGroupName=dg, ec2TagFilters=filters
    )
    assert resp.get("hooksNotCleanedUp", []) == [], (
        f"an update that left the groups alone reported hooks not cleaned up: {resp!r}"
    )

    after = _wait_for(
        lambda: cd.get_deployment_group(applicationName=app, deploymentGroupName=dg)[
            "deploymentGroupInfo"],
        lambda info: info.get("ec2TagFilters") == filters,
        what="the updated tag filters on the deployment group",
    )
    assert after["autoScalingGroups"] == recorded, (
        f"autoScalingGroups changed from {recorded!r} to {after['autoScalingGroups']!r} "
        "though the update did not specify it"
    )
    _holds_steady(
        lambda: (
            _codedeploy_hooks(asg, group),
            cd.get_deployment_group(applicationName=app, deploymentGroupName=dg)[
                "deploymentGroupInfo"]["autoScalingGroups"],
        ),
        (installed, recorded),
        what="the hooks and recorded groups after an update that did not specify autoScalingGroups",
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
