"""tag-scoped-update-of-a-group-tagged-outside-the-scope-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'tag-scoped-update-of-a-group-tagged-outside-the-scope-rejected'
GROUP = 'tag-scoped-update'
SERVICES = ['autoscaling', 'iam']

_ACTION = "autoscaling:UpdateAutoScalingGroup"
_AMI_PARAMETER = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"
_SIZE = "t3.micro"
_SCOPE_KEY = "access-scope"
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


def _group(asc, name: str) -> dict:
    found = asc.describe_auto_scaling_groups(AutoScalingGroupNames=[name])["AutoScalingGroups"]
    assert len(found) == 1, f"describing group {name} returned {len(found)} groups"
    return found[0]


def _scope_of(asc, name: str) -> list:
    tags_on = asc.describe_tags(Filters=[
        {"Name": "auto-scaling-group", "Values": [name]},
        {"Name": "key", "Values": [_SCOPE_KEY]},
    ])["Tags"]
    return [t["Value"] for t in tags_on]


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A role allowed UpdateAutoScalingGroup only where the group's tag matches is refused on a group
    tagged otherwise, which keeps its size, and the same call works once the tag is brought in scope.
    """
    asc = ctx.client("autoscaling")
    ec2 = ctx.client("ec2")
    iam = ctx.client("iam")
    ssm = ctx.client("ssm")
    sts = ctx.client("sts")
    labels = [{"Key": "sim2real", "Value": CHECK}]

    subnet = _subnet(ctx, ec2, labels)
    template = _template(ctx, ec2, ssm, labels)
    caller, session_arn = _scoped_caller(ctx, iam, sts, [{
        "Effect": "Allow", "Action": _ACTION, "Resource": "*",
        "Condition": {"StringEquals": {f"autoscaling:ResourceTag/{_SCOPE_KEY}": "granted"}},
    }])

    def _make(scope: str) -> str:
        name = ctx.unique_name("sim2real-xsvc-asg-")
        asc.create_auto_scaling_group(
            AutoScalingGroupName=name, MinSize=0, MaxSize=0, DesiredCapacity=0,
            LaunchTemplate={"LaunchTemplateName": template, "Version": "$Latest"},
            VPCZoneIdentifier=subnet,
            Tags=[
                {"Key": "sim2real", "Value": CHECK, "PropagateAtLaunch": True},
                {"Key": _SCOPE_KEY, "Value": scope, "PropagateAtLaunch": False},
            ],
        )
        ctx.on_cleanup(lambda g=name: _remove_group(asc, g))
        return name

    inside = _make("granted")
    outside = _make("withheld")

    _while_denied(lambda: caller.update_auto_scaling_group(AutoScalingGroupName=inside, MaxSize=1),
                  "the in-scope update")
    grown = _until(lambda: _group(asc, inside), lambda g: g["MaxSize"] == 1,
                   "the in-scope group's MaxSize reading 1", 60.0)
    assert grown["DesiredCapacity"] == 0, f"the in-scope update moved DesiredCapacity: {grown!r}"

    target = _group(asc, outside)["AutoScalingGroupARN"]
    got = _refusal(lambda: caller.update_auto_scaling_group(AutoScalingGroupName=outside, MaxSize=1))
    assert got == ("AccessDenied", (
        f"User: {session_arn} is not authorized to perform: {_ACTION} on resource: {target} "
        f"because no identity-based policy allows the {_ACTION} action"
    )), f"the out-of-scope update answered {got!r}"
    kept = _group(asc, outside)
    assert (kept["MinSize"], kept["MaxSize"], kept["DesiredCapacity"]) == (0, 0, 0), (
        f"the refused update changed the group's size to {kept!r}"
    )

    asc.create_or_update_tags(Tags=[{
        "ResourceId": outside, "ResourceType": "auto-scaling-group",
        "Key": _SCOPE_KEY, "Value": "granted", "PropagateAtLaunch": False,
    }])
    _until(lambda: _scope_of(asc, outside), lambda v: v == ["granted"],
           "the retagged scope reading granted", 60.0)
    _while_denied(lambda: caller.update_auto_scaling_group(AutoScalingGroupName=outside, MaxSize=1),
                  "the update once the group is in scope")
    now = _until(lambda: _group(asc, outside), lambda g: g["MaxSize"] == 1,
                 "the retagged group's MaxSize reading 1", 60.0)
    assert (now["MinSize"], now["DesiredCapacity"]) == (0, 0), f"the retagged group reads {now!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
