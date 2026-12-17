"""deployment-group-role-without-auto-scaling-access-rejected-until-granted."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deployment-group-role-without-auto-scaling-access-rejected-until-granted"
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
_GRANTED_ACTIONS = [
    "ec2:DescribeInstances",
    "ec2:DescribeInstanceStatus",
    "tag:GetResources",
    "autoscaling:DeleteLifecycleHook",
    "autoscaling:DescribeAutoScalingGroups",
    "autoscaling:DescribeLifecycleHooks",
    "autoscaling:PutLifecycleHook",
    "autoscaling:RecordLifecycleActionHeartbeat",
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
    vpc = ec2.create_vpc(CidrBlock="10.63.0.0/16", TagSpecifications=tag_spec("vpc"))["Vpc"]["VpcId"]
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
        VpcId=vpc, CidrBlock="10.63.1.0/24", AvailabilityZone=zones[0],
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


def _service_role(ctx) -> tuple[str, str]:
    """A role CodeDeploy may assume granted every hook action it needs but CompleteLifecycleAction."""
    iam = ctx.client("iam")
    role = ctx.unique_name("sim2real-xsvc-cd-")
    arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(_TRUST), Tags=_TAG
    )["Role"]["Arn"]
    ctx.on_cleanup(_gone_ok(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    _put_policy(ctx, role, "most-hook-actions", _GRANTED_ACTIONS)
    return role, arn


def _put_policy(ctx, role: str, name: str, actions: list) -> None:
    """Attach one inline Allow policy for ``actions`` and register its removal."""
    iam = ctx.client("iam")
    iam.put_role_policy(
        RoleName=role, PolicyName=name,
        PolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Action": actions, "Resource": "*"}],
        }),
    )
    ctx.on_cleanup(_gone_ok(
        lambda: iam.delete_role_policy(RoleName=role, PolicyName=name), "NoSuchEntity"
    ))


def _retry_role(fn, *, attempts: int = 10):
    """Call ``fn`` until it stops answering InvalidRoleException, as a role change propagates."""
    for attempt in range(attempts):
        try:
            return fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidRoleException" or attempt == attempts - 1:
                raise
            time.sleep(min(2 ** attempt, 15))


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; an unexpected success raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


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


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CodeDeploy refuses to add an Auto Scaling group when its service role lacks
    autoscaling:CompleteLifecycleAction, naming that permission, installs no hook, and the same
    update succeeds once the role is granted it.

    Reference: https://docs.aws.amazon.com/codedeploy/latest/userguide/integrations-aws-auto-scaling.html
    """
    asg = ctx.client("autoscaling")
    cd = ctx.client("codedeploy")

    subnet = _subnet(ctx)
    group = _empty_group(ctx, subnet)
    role, role_arn = _service_role(ctx)

    app = ctx.unique_name("sim2real-xsvc-app-")
    cd.create_application(applicationName=app, computePlatform="Server",
                          tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_gone_ok(lambda: cd.delete_application(applicationName=app),
                            "ApplicationDoesNotExistException"))
    dg = ctx.unique_name("sim2real-xsvc-dg-")
    # Positive control: the role is assumable, so a deployment group without a group is accepted.
    _retry_role(lambda: cd.create_deployment_group(
        applicationName=app, deploymentGroupName=dg, serviceRoleArn=role_arn,
        tags=[{"Key": "sim2real", "Value": CHECK}],
    ))
    ctx.on_cleanup(_gone_ok(
        lambda: cd.delete_deployment_group(applicationName=app, deploymentGroupName=dg),
        "DeploymentGroupDoesNotExistException", "ApplicationDoesNotExistException",
    ))

    def _add_group():
        return cd.update_deployment_group(
            applicationName=app, currentDeploymentGroupName=dg, autoScalingGroups=[group]
        )

    code, message = _refusal(_add_group)
    assert code == "InvalidRoleException", (
        f"adding a group through a role without CompleteLifecycleAction answered {code!r}: {message!r}"
    )
    assert message.startswith("The service role ") and message.endswith(
        " doesn't have permission to perform the following operation: "
        "autoscaling:CompleteLifecycleAction"
    ), f"the refusal should name the one Auto Scaling permission the role lacks: {message!r}"
    info = cd.get_deployment_group(applicationName=app, deploymentGroupName=dg)[
        "deploymentGroupInfo"]
    assert info.get("autoScalingGroups", []) == [], (
        f"the refused update still recorded groups: {info['autoScalingGroups']!r}"
    )
    assert _codedeploy_hooks(asg, group) == {}, (
        f"the refused update left hooks on the group: {_codedeploy_hooks(asg, group)!r}"
    )

    _put_policy(ctx, role, "complete-lifecycle", ["autoscaling:CompleteLifecycleAction"])
    resp = _retry_role(_add_group)
    assert resp.get("hooksNotCleanedUp", []) == [], f"the granted update reported {resp!r}"
    recorded = cd.get_deployment_group(applicationName=app, deploymentGroupName=dg)[
        "deploymentGroupInfo"]["autoScalingGroups"]
    assert [g["name"] for g in recorded] == [group], (
        f"once granted, the deployment group should record the group: {recorded!r}"
    )
    hook = _launch_hook_name(recorded[0], dg)
    held = _wait_for(lambda: _codedeploy_hooks(asg, group), lambda h: hook in h,
                     what="the launch hook after the role was granted Auto Scaling access")
    assert held == {hook: "autoscaling:EC2_INSTANCE_LAUNCHING"}, (
        f"the group should hold exactly the recorded launch hook: {held!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
