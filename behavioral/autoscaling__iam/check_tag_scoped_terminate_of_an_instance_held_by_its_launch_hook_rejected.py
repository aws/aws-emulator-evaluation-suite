"""tag-scoped-terminate-of-an-instance-held-by-its-launch-hook-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'tag-scoped-terminate-of-an-instance-held-by-its-launch-hook-rejected'
GROUP = 'tag-scoped-termination'
SERVICES = ['autoscaling', 'iam']

_HOOK = "hold-entry"
_DONE = {"Successful", "Failed", "Cancelled"}
_AMI_PARAMETER = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"
_SIZE = "t3.micro"
_SCOPE_KEY = "access-scope"
_LAUNCH_WAIT_S = 600.0
_DRAIN_WAIT_S = 600.0


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _until(read, done, what: str, budget_s: float):
    """Read until ``done(value)`` holds; running out of time raises with the last value seen."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} did not hold within {budget_s:.0f}s; last read {value!r}")
        time.sleep(2)


def _while_denied(fn, what: str):
    """Call ``fn`` through IAM propagation: AccessDenied is retried, ten attempts at most."""
    pause = 1.0
    for attempt in range(10):
        try:
            return fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDenied" or attempt == 9:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 16.0)
    raise AssertionError(f"{what} never got past AccessDenied")


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; a success raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but succeeded: {result!r}")


def _subnet(ctx, ec2, labels: list) -> str:
    """A private VPC and one subnet in a zone that offers the instance size."""
    offered = {
        o["Location"]
        for o in ec2.describe_instance_type_offerings(
            LocationType="availability-zone",
            Filters=[{"Name": "instance-type", "Values": [_SIZE]}],
        )["InstanceTypeOfferings"]
    }
    zones = sorted(
        z["ZoneName"]
        for z in ec2.describe_availability_zones(
            Filters=[{"Name": "state", "Values": ["available"]}]
        )["AvailabilityZones"]
        if z["ZoneName"] in offered
    )
    assert zones, f"no available zone offers {_SIZE}; offered in {sorted(offered)!r}"

    def _net_delete(undo):
        # An instance's interface can hold the subnet for a while after the group is gone.
        def go():
            pause = 2.0
            for _ in range(10):
                try:
                    undo()
                    return
                except ClientError as exc:
                    code = exc.response["Error"]["Code"]
                    if code.endswith(".NotFound"):
                        return
                    if code != "DependencyViolation":
                        raise
                time.sleep(pause)
                pause = min(pause * 2, 30.0)
            raise AssertionError("network still has dependents after ten deletes")
        return go

    vpc = ec2.create_vpc(
        CidrBlock="10.91.0.0/16", TagSpecifications=[{"ResourceType": "vpc", "Tags": labels}]
    )["Vpc"]["VpcId"]
    ctx.on_cleanup(_net_delete(lambda v=vpc: ec2.delete_vpc(VpcId=v)))
    subnet = ec2.create_subnet(
        VpcId=vpc, CidrBlock="10.91.4.0/24", AvailabilityZone=zones[0],
        TagSpecifications=[{"ResourceType": "subnet", "Tags": labels}],
    )["Subnet"]["SubnetId"]
    ctx.on_cleanup(_net_delete(lambda s=subnet: ec2.delete_subnet(SubnetId=s)))
    return subnet


def _template(ctx, ec2, ssm, labels: list) -> str:
    name = ctx.unique_name("sim2real-xsvc-lt-")
    image = ssm.get_parameter(Name=_AMI_PARAMETER)["Parameter"]["Value"]
    ec2.create_launch_template(
        LaunchTemplateName=name,
        LaunchTemplateData={"ImageId": image, "InstanceType": _SIZE},
        TagSpecifications=[{"ResourceType": "launch-template", "Tags": labels}],
    )
    ctx.on_cleanup(_teardown(lambda n=name: ec2.delete_launch_template(LaunchTemplateName=n),
                             "InvalidLaunchTemplateName.NotFoundException"))
    return name


def _remove_group(asc, name: str) -> None:
    """Force-delete a group and wait until no describe returns it."""
    try:
        asc.delete_auto_scaling_group(AutoScalingGroupName=name, ForceDelete=True)
    except ClientError as exc:
        err = exc.response["Error"]
        if not (err["Code"] == "ValidationError" and "not found" in err["Message"]):
            raise
    _until(lambda: asc.describe_auto_scaling_groups(AutoScalingGroupNames=[name])["AutoScalingGroups"],
           lambda groups: not groups, f"deletion of group {name}", _DRAIN_WAIT_S)


def _scoped_caller(ctx, iam, sts, statements: list):
    """An autoscaling client signed by a fresh role that holds only ``statements``."""
    partition = sts.get_caller_identity()["Arn"].split(":")[1]
    role = ctx.unique_name("sim2real-xsvc-scoped-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Action": "sts:AssumeRole",
        "Principal": {"AWS": f"arn:{partition}:iam::{ctx.account}:root"}}]}
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda r=role: iam.delete_role(RoleName=r), "NoSuchEntity"))
    iam.put_role_policy(RoleName=role, PolicyName="scoped",
                        PolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": statements}))
    ctx.on_cleanup(_teardown(lambda r=role: iam.delete_role_policy(RoleName=r, PolicyName="scoped"),
                             "NoSuchEntity"))
    session = _while_denied(lambda: sts.assume_role(RoleArn=role_arn, RoleSessionName="scoped"),
                            "assuming the scoped role")
    keys = session["Credentials"]
    client = ctx.client("autoscaling", creds={
        "aws_access_key_id": keys["AccessKeyId"],
        "aws_secret_access_key": keys["SecretAccessKey"],
        "aws_session_token": keys["SessionToken"],
    })
    return client, session["AssumedRoleUser"]["Arn"]


def _members(asc, group: str) -> list:
    found = asc.describe_auto_scaling_groups(AutoScalingGroupNames=[group])["AutoScalingGroups"]
    assert len(found) == 1, f"describing group {group} returned {len(found)} groups"
    return found[0]["Instances"]


def _activities(asc, group: str) -> list:
    pages = asc.get_paginator("describe_scaling_activities").paginate(AutoScalingGroupName=group)
    return [a for page in pages for a in page["Activities"]]


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A role allowed to terminate by the group's tag is refused ScalingActivityInProgress, naming the
    launch activity, while a launch hook holds the instance; the same call works once it is completed.
    """
    asc = ctx.client("autoscaling")
    ec2 = ctx.client("ec2")
    iam = ctx.client("iam")
    ssm = ctx.client("ssm")
    sts = ctx.client("sts")
    labels = [{"Key": "sim2real", "Value": CHECK}]

    subnet = _subnet(ctx, ec2, labels)
    template = _template(ctx, ec2, ssm, labels)
    caller, _ = _scoped_caller(ctx, iam, sts, [{
        "Effect": "Allow",
        "Action": "autoscaling:TerminateInstanceInAutoScalingGroup",
        "Resource": "*",
        "Condition": {"StringEquals": {f"autoscaling:ResourceTag/{_SCOPE_KEY}": "granted"}},
    }])

    group = ctx.unique_name("sim2real-xsvc-asg-")
    asc.create_auto_scaling_group(
        AutoScalingGroupName=group, MinSize=0, MaxSize=1, DesiredCapacity=1,
        LaunchTemplate={"LaunchTemplateName": template, "Version": "$Latest"},
        VPCZoneIdentifier=subnet,
        LifecycleHookSpecificationList=[{
            "LifecycleHookName": _HOOK,
            "LifecycleTransition": "autoscaling:EC2_INSTANCE_LAUNCHING",
            "HeartbeatTimeout": 900,
            "DefaultResult": "ABANDON",
        }],
        Tags=[
            {"Key": "sim2real", "Value": CHECK, "PropagateAtLaunch": True},
            {"Key": _SCOPE_KEY, "Value": "granted", "PropagateAtLaunch": False},
        ],
    )
    ctx.on_cleanup(lambda g=group: _remove_group(asc, g))

    waiting = _until(lambda: _members(asc, group),
                     lambda ins: len(ins) == 1 and ins[0]["LifecycleState"] == "Pending:Wait",
                     "one instance held in Pending:Wait", _LAUNCH_WAIT_S)
    instance = waiting[0]["InstanceId"]
    open_launches = [a["ActivityId"] for a in _activities(asc, group) if a["StatusCode"] not in _DONE]
    assert len(open_launches) == 1, f"expected one unfinished launch activity, got {open_launches!r}"
    launch = open_launches[0]

    # AccessDenied here only means the new role's policy is not yet visible; ten tries at most.
    pause = 1.0
    for _ in range(10):
        got = _refusal(lambda: caller.terminate_instance_in_auto_scaling_group(
            InstanceId=instance, ShouldDecrementDesiredCapacity=True))
        if got[0] != "AccessDenied":
            break
        time.sleep(pause)
        pause = min(pause * 2, 16.0)
    expected = ("ScalingActivityInProgress", f"Activity {launch} is in progress.")
    assert got == expected, f"terminating the held instance answered {got!r}, not {expected!r}"

    held = _members(asc, group)
    assert [(i["InstanceId"], i["LifecycleState"]) for i in held] == [(instance, "Pending:Wait")], (
        f"after the refusal the group's instances read {held!r}"
    )
    shape = asc.describe_auto_scaling_groups(AutoScalingGroupNames=[group])["AutoScalingGroups"][0]
    assert shape["DesiredCapacity"] == 1, f"the refusal left DesiredCapacity {shape['DesiredCapacity']!r}"
    terminations = [a["ActivityId"] for a in _activities(asc, group) if a["ActivityId"] != launch]
    assert terminations == [], f"the refused request recorded activities {terminations!r}"

    asc.complete_lifecycle_action(
        LifecycleHookName=_HOOK, AutoScalingGroupName=group,
        LifecycleActionResult="CONTINUE", InstanceId=instance)
    _until(lambda: _members(asc, group),
           lambda ins: [(i["InstanceId"], i["LifecycleState"]) for i in ins] == [(instance, "InService")],
           f"instance {instance} entering service", _LAUNCH_WAIT_S)

    accepted = caller.terminate_instance_in_auto_scaling_group(
        InstanceId=instance, ShouldDecrementDesiredCapacity=True)
    assert accepted["Activity"]["AutoScalingGroupName"] == group, (
        f"the accepted termination names group {accepted['Activity']['AutoScalingGroupName']!r}"
    )
    drained = _until(
        lambda: asc.describe_auto_scaling_groups(AutoScalingGroupNames=[group])["AutoScalingGroups"][0],
        lambda g: not g["Instances"], f"instance {instance} leaving the group", _DRAIN_WAIT_S)
    assert drained["DesiredCapacity"] == 0, (
        f"after the accepted termination DesiredCapacity reads {drained['DesiredCapacity']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
