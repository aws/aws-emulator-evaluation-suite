"""delete-deployment-group-removes-launch-and-termination-hooks."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'delete-deployment-group-removes-launch-and-termination-hooks'
GROUP = 'auto-scaling'
SERVICES = ['codedeploy']

_INSTANCE_TYPE = "t3.micro"
_AMI = "resolve:ssm:/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"
_LAUNCHING = "autoscaling:EC2_INSTANCE_LAUNCHING"
_TERMINATING = "autoscaling:EC2_INSTANCE_TERMINATING"
_TAG = {"Key": "sim2real", "Value": "codedeploy-asg-delete"}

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
    vpc = ec2.create_vpc(CidrBlock="10.72.0.0/16", TagSpecifications=spec("vpc"))["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_vpc(VpcId=vpc), "InvalidVpcID.NotFound"))
    subnet = ec2.create_subnet(VpcId=vpc, CidrBlock="10.72.1.0/24", AvailabilityZone=zones[0],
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
    """A deployment group with termination hooks enabled installs a launch and a termination hook on its
    Auto Scaling group, and deleting the deployment group removes both and leaves no group to read.

    Reference: https://docs.aws.amazon.com/codedeploy/latest/userguide/integrations-aws-auto-scaling.html
    """
    cd = ctx.client("codedeploy")
    asg = ctx.client("autoscaling")

    role_arn = _service_role(ctx)
    subnet = _subnet(ctx)
    template = _launch_template(ctx)
    group = _empty_group(ctx, template, subnet)

    app = ctx.unique_name("sim2real-cd-asgdel-app-")
    cd.create_application(applicationName=app, computePlatform="Server",
                          tags=[{"Key": "sim2real", "Value": "codedeploy-asg-delete"}])
    ctx.on_cleanup(_teardown(lambda: cd.delete_application(applicationName=app),
                             "ApplicationDoesNotExistException"))
    dg = ctx.unique_name("sim2real-cd-asgdel-dg-")
    _create_group_with_role_retry(
        cd, applicationName=app, deploymentGroupName=dg, serviceRoleArn=role_arn,
        autoScalingGroups=[group], terminationHookEnabled=True,
        deploymentStyle={"deploymentType": "IN_PLACE", "deploymentOption": "WITHOUT_TRAFFIC_CONTROL"},
    )
    ctx.on_cleanup(_teardown(
        lambda: cd.delete_deployment_group(applicationName=app, deploymentGroupName=dg),
        "DeploymentGroupDoesNotExistException", "ApplicationDoesNotExistException",
    ))

    info = cd.get_deployment_group(applicationName=app, deploymentGroupName=dg)["deploymentGroupInfo"]
    assert info.get("terminationHookEnabled") is True, (
        f"terminationHookEnabled read back as {info.get('terminationHookEnabled')!r}"
    )
    listed = info["autoScalingGroups"]
    assert [g["name"] for g in listed] == [group], f"deployment group lists {listed!r}"
    launch_hook = listed[0].get("hook")
    termination_hook = listed[0].get("terminationHook")
    assert isinstance(launch_hook, str) and launch_hook, f"no launch hook recorded: {listed!r}"
    assert isinstance(termination_hook, str) and termination_hook, (
        f"no termination hook recorded: {listed!r}"
    )
    assert launch_hook != termination_hook, f"one name recorded for both hooks: {listed!r}"
    installed = _hooks(asg, group)
    assert installed.get(launch_hook) == _LAUNCHING, (
        f"the recorded launch hook is not on the Auto Scaling group as a launch hook: {installed!r}"
    )
    assert installed.get(termination_hook) == _TERMINATING, (
        f"the recorded termination hook is not on the group as a termination hook: {installed!r}"
    )

    deleted = cd.delete_deployment_group(applicationName=app, deploymentGroupName=dg)
    assert deleted.get("hooksNotCleanedUp", []) == [], f"hooks left behind: {deleted!r}"
    left = _hooks(asg, group)
    assert launch_hook not in left and termination_hook not in left, (
        f"the Auto Scaling group still carries CodeDeploy hooks after the delete: {left!r}"
    )

    try:
        answer = cd.get_deployment_group(applicationName=app, deploymentGroupName=dg)
    except ClientError as exc:
        gone = (exc.response["Error"]["Code"], exc.response["Error"].get("Message", ""))
    else:
        raise AssertionError(f"the deleted deployment group still reads: {answer!r}")
    assert gone == ("DeploymentGroupDoesNotExistException", f"No Deployment Group found for name: {dg}"), (
        f"reading the deleted deployment group answered {gone!r}"
    )
    names = [n for page in cd.get_paginator("list_deployment_groups").paginate(applicationName=app)
             for n in page["deploymentGroups"]]
    assert dg not in names, f"the deleted deployment group still lists: {names!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
