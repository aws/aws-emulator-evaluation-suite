"""describe-only-role-pages-tagged-groups-through-next-token."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'describe-only-role-pages-tagged-groups-through-next-token'
GROUP = 'tag-scoped-describe'
SERVICES = ['autoscaling', 'iam']

_SET_KEY = "page-set"
_AMI_PARAMETER = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"
_SIZE = "t3.micro"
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


@tags("axis:happy-path", "cap:c7", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A role granted only DescribeAutoScalingGroups on every resource pages a tag filter one group
    at a time: the first page carries a NextToken, the last none, and together they hold both groups.
    """
    asc = ctx.client("autoscaling")
    ec2 = ctx.client("ec2")
    iam = ctx.client("iam")
    ssm = ctx.client("ssm")
    sts = ctx.client("sts")
    labels = [{"Key": "sim2real", "Value": CHECK}]
    marker = ctx.unique_name("sim2real-pages-")
    by_set = [{"Name": f"tag:{_SET_KEY}", "Values": [marker]}]

    subnet = _subnet(ctx, ec2, labels)
    template = _template(ctx, ec2, ssm, labels)
    caller, _ = _scoped_caller(ctx, iam, sts, [{
        "Effect": "Allow", "Action": "autoscaling:DescribeAutoScalingGroups", "Resource": "*"}])

    names = []
    for _ in range(2):
        name = ctx.unique_name("sim2real-xsvc-asg-")
        asc.create_auto_scaling_group(
            AutoScalingGroupName=name, MinSize=0, MaxSize=0, DesiredCapacity=0,
            LaunchTemplate={"LaunchTemplateName": template, "Version": "$Latest"},
            VPCZoneIdentifier=subnet,
            Tags=[
                {"Key": "sim2real", "Value": CHECK, "PropagateAtLaunch": True},
                {"Key": _SET_KEY, "Value": marker, "PropagateAtLaunch": False},
            ],
        )
        ctx.on_cleanup(lambda g=name: _remove_group(asc, g))
        names.append(name)

    _until(lambda: _while_denied(
               lambda: caller.describe_auto_scaling_groups(Filters=by_set, MaxRecords=2),
               "the describe-only role's first describe"),
           lambda page: sorted(g["AutoScalingGroupName"] for g in page["AutoScalingGroups"])
           == sorted(names),
           "both tagged groups visible to the role", 120.0)

    first = caller.describe_auto_scaling_groups(Filters=by_set, MaxRecords=1)
    first_names = [g["AutoScalingGroupName"] for g in first["AutoScalingGroups"]]
    assert len(first_names) == 1, f"a one-record page held {first_names!r}"
    token = first.get("NextToken")
    assert isinstance(token, str) and token, f"the first of two pages carried NextToken {token!r}"

    last = caller.describe_auto_scaling_groups(Filters=by_set, MaxRecords=1, NextToken=token)
    last_names = [g["AutoScalingGroupName"] for g in last["AutoScalingGroups"]]
    assert len(last_names) == 1, f"the second one-record page held {last_names!r}"
    assert "NextToken" not in last, f"the last page still carried NextToken {last['NextToken']!r}"
    assert sorted(first_names + last_names) == sorted(names), (
        f"the pages held {first_names!r} then {last_names!r}, not each of {sorted(names)!r} once"
    )

    whole = caller.describe_auto_scaling_groups(Filters=by_set, MaxRecords=2)
    assert "NextToken" not in whole, f"a page holding both groups carried NextToken {whole['NextToken']!r}"
    assert sorted(g["AutoScalingGroupName"] for g in whole["AutoScalingGroups"]) == sorted(names), (
        f"a two-record page held {[g['AutoScalingGroupName'] for g in whole['AutoScalingGroups']]!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
