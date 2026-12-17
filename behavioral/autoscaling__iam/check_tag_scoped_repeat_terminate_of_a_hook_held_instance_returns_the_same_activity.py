"""tag-scoped-repeat-terminate-of-a-hook-held-instance-returns-the-same-activity."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'tag-scoped-repeat-terminate-of-a-hook-held-instance-returns-the-same-activity'
GROUP = 'tag-scoped-termination'
SERVICES = ['autoscaling', 'iam']

_HOOK = "hold-exit"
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


def _activity_ids(asc, group: str) -> set:
    pages = asc.get_paginator("describe_scaling_activities").paginate(AutoScalingGroupName=group)
    return {a["ActivityId"] for page in pages for a in page["Activities"]}


@tags("axis:happy-path", "cap:c7", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A role allowed to terminate by the group's tag starts a termination; repeating the request
    while the termination hook holds the instance returns that same activity and starts none.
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
            "LifecycleTransition": "autoscaling:EC2_INSTANCE_TERMINATING",
            "HeartbeatTimeout": 900,
            "DefaultResult": "CONTINUE",
        }],
        Tags=[
            {"Key": "sim2real", "Value": CHECK, "PropagateAtLaunch": True},
            {"Key": _SCOPE_KEY, "Value": "granted", "PropagateAtLaunch": False},
        ],
    )
    ctx.on_cleanup(lambda g=group: _remove_group(asc, g))

    serving = _until(lambda: _members(asc, group),
                     lambda ins: len(ins) == 1 and ins[0]["LifecycleState"] == "InService",
                     "one InService instance", _LAUNCH_WAIT_S)
    instance = serving[0]["InstanceId"]

    started = _while_denied(
        lambda: caller.terminate_instance_in_auto_scaling_group(
            InstanceId=instance, ShouldDecrementDesiredCapacity=True),
        "the scoped role's first termination request")
    activity = started["Activity"]["ActivityId"]
    held = _until(lambda: asc.describe_auto_scaling_instances(InstanceIds=[instance])[
                      "AutoScalingInstances"],
                  lambda ins: [i["LifecycleState"] for i in ins] == ["Terminating:Wait"],
                  f"instance {instance} held in Terminating:Wait", _LAUNCH_WAIT_S)
    assert held[0]["AutoScalingGroupName"] == group, f"held instance reads {held!r}"
    before = _activity_ids(asc, group)
    assert activity in before, f"activity {activity} is not among the group's {sorted(before)!r}"

    again = caller.terminate_instance_in_auto_scaling_group(
        InstanceId=instance, ShouldDecrementDesiredCapacity=True)
    assert again["Activity"]["ActivityId"] == activity, (
        f"the repeated request answered activity {again['Activity']['ActivityId']!r}, "
        f"not the in-progress {activity!r}"
    )
    assert again["Activity"]["AutoScalingGroupName"] == group, (
        f"the repeated request names group {again['Activity']['AutoScalingGroupName']!r}"
    )

    still = asc.describe_auto_scaling_instances(InstanceIds=[instance])["AutoScalingInstances"]
    assert [i["LifecycleState"] for i in still] == ["Terminating:Wait"], (
        f"after the repeated request the instance reads {still!r}"
    )
    after = _activity_ids(asc, group)
    assert after == before, f"the repeated request changed the activities: {sorted(after ^ before)!r}"
    shape = asc.describe_auto_scaling_groups(AutoScalingGroupNames=[group])["AutoScalingGroups"][0]
    assert shape["DesiredCapacity"] == 0, f"DesiredCapacity reads {shape['DesiredCapacity']!r}"

    asc.complete_lifecycle_action(
        LifecycleHookName=_HOOK, AutoScalingGroupName=group,
        LifecycleActionResult="CONTINUE", InstanceId=instance)
    _until(lambda: _members(asc, group), lambda ins: not ins,
           f"instance {instance} leaving the group", _DRAIN_WAIT_S)
    pages = asc.get_paginator("describe_scaling_activities").paginate(
        AutoScalingGroupName=group, ActivityIds=[activity])
    status = [a["StatusCode"] for page in pages for a in page["Activities"]]
    assert status == ["Successful"], f"the first termination activity ended as {status!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
