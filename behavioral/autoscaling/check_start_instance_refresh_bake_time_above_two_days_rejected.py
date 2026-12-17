"""start-instance-refresh-bake-time-above-two-days-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "start-instance-refresh-bake-time-above-two-days-rejected"
GROUP = "instance-refresh"
SERVICES = ["autoscaling"]

MAX_BAKE_S = 172800
GROUP_BUDGET_S = 240
_AMI_PARAM = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"
_FINAL = {"Successful", "Failed", "Cancelled", "RollbackSuccessful", "RollbackFailed"}


def _gone(undo, *codes: str):
    """A teardown calling ``undo``; only the named not-found codes count as already deleted."""

    def call() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes:
                raise

    return call


def _wait(read, done, what: str, budget_s: float):
    """Read until ``done(value)``; raise naming the last value when ``budget_s`` runs out."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached within {budget_s:.0f}s; last read {value!r}")
        time.sleep(2)


def _network(ctx, ec2) -> str:
    """A tagged VPC and one subnet, in an available zone that offers t3.micro."""
    spec = lambda kind: [{"ResourceType": kind, "Tags": [{"Key": "sim2real", "Value": CHECK}]}]  # noqa: E731
    vpc = ec2.create_vpc(CidrBlock="10.62.0.0/16", TagSpecifications=spec("vpc"))["Vpc"]["VpcId"]
    ctx.on_cleanup(_gone(lambda: ec2.delete_vpc(VpcId=vpc), "InvalidVpcID.NotFound"))
    offered = {
        o["Location"]
        for o in ec2.describe_instance_type_offerings(
            LocationType="availability-zone",
            Filters=[{"Name": "instance-type", "Values": ["t3.micro"]}],
        )["InstanceTypeOfferings"]
    }
    zones = sorted(
        z["ZoneName"]
        for z in ec2.describe_availability_zones(
            Filters=[{"Name": "state", "Values": ["available"]}]
        )["AvailabilityZones"]
        if z["ZoneName"] in offered
    )
    assert zones, f"no available zone offers t3.micro; offerings were {sorted(offered)!r}"
    subnet = ec2.create_subnet(
        VpcId=vpc, CidrBlock="10.62.8.0/24", AvailabilityZone=zones[0],
        TagSpecifications=spec("subnet"),
    )["Subnet"]["SubnetId"]
    ctx.on_cleanup(_gone(lambda: ec2.delete_subnet(SubnetId=subnet), "InvalidSubnetID.NotFound"))
    return subnet


def _drop_group(asg, name: str) -> None:
    """Force-delete the group and wait until no describe lists it, so its template can go."""
    try:
        asg.delete_auto_scaling_group(AutoScalingGroupName=name, ForceDelete=True)
    except ClientError as exc:
        err = exc.response["Error"]
        if err["Code"] != "ValidationError" or "name not found" not in err.get("Message", ""):
            raise
    _wait(
        lambda: asg.describe_auto_scaling_groups(AutoScalingGroupNames=[name])["AutoScalingGroups"],
        lambda groups: groups == [],
        f"deletion of group {name}",
        150,
    )


def _error(fn) -> tuple[str, str]:
    """(code, message) of the refusal ``fn`` raises; an unexpected success raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected the call to be refused, but it returned {result!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """StartInstanceRefresh refuses a BakeTime one second past its 172800-second maximum and starts
    no refresh, while the maximum itself is accepted and recorded on the refresh.

    Reference: https://docs.aws.amazon.com/autoscaling/ec2/APIReference/API_RefreshPreferences.html
    """
    ec2 = ctx.client("ec2")
    asg = ctx.client("autoscaling")
    ami = ctx.client("ssm").get_parameter(Name=_AMI_PARAM)["Parameter"]["Value"]
    subnet = _network(ctx, ec2)

    lt_id = ec2.create_launch_template(
        LaunchTemplateName=ctx.unique_name("sim2real-behav-bakemax-lt-"),
        LaunchTemplateData={"ImageId": ami, "InstanceType": "t3.micro"},
        TagSpecifications=[
            {"ResourceType": "launch-template", "Tags": [{"Key": "sim2real", "Value": CHECK}]}
        ],
    )["LaunchTemplate"]["LaunchTemplateId"]
    ctx.on_cleanup(
        _gone(
            lambda: ec2.delete_launch_template(LaunchTemplateId=lt_id),
            "InvalidLaunchTemplateId.NotFound",
        )
    )

    group = ctx.unique_name("sim2real-behav-bakemax-asg-")
    asg.create_auto_scaling_group(
        AutoScalingGroupName=group,
        MinSize=0,
        MaxSize=1,
        DesiredCapacity=0,
        LaunchTemplate={"LaunchTemplateId": lt_id, "Version": "1"},
        VPCZoneIdentifier=subnet,
        Tags=[{"Key": "sim2real", "Value": CHECK, "PropagateAtLaunch": True}],
    )
    ctx.on_cleanup(lambda: _drop_group(asg, group))

    def _start(bake: int):
        return asg.start_instance_refresh(
            AutoScalingGroupName=group, Preferences={"BakeTime": bake}
        )["InstanceRefreshId"]

    def _listed() -> list:
        seen, token = [], None
        while True:
            page = asg.describe_instance_refreshes(
                AutoScalingGroupName=group, **({"NextToken": token} if token else {})
            )
            seen.extend(page["InstanceRefreshes"])
            token = page.get("NextToken")
            if not token:
                return seen

    got = _error(lambda: _start(MAX_BAKE_S + 1))
    assert got == (
        "ValidationError",
        f"1 validation error detected: Value '{MAX_BAKE_S + 1}' at 'preferences.bakeTime' failed "
        f"to satisfy constraint: Member must have value less than or equal to {MAX_BAKE_S}",
    ), (
        f"a BakeTime of {MAX_BAKE_S + 1} was answered {got!r}"
    )
    assert _listed() == [], f"the refused request left refreshes behind: {_listed()!r}"

    accepted = _start(MAX_BAKE_S)
    final = _wait(
        lambda: [r for r in _listed() if r["InstanceRefreshId"] == accepted],
        lambda found: len(found) == 1 and found[0]["Status"] in _FINAL,
        "a final status for the refresh at the maximum bake time",
        GROUP_BUDGET_S,
    )[0]
    assert (final["Status"], final["Preferences"].get("BakeTime")) == ("Successful", MAX_BAKE_S), (
        f"the refresh at the maximum ended {final['Status']!r} with BakeTime "
        f"{final['Preferences'].get('BakeTime')!r}, expected Successful and {MAX_BAKE_S}"
    )
    assert [r["InstanceRefreshId"] for r in _listed()] == [accepted], (
        f"the group lists {len(_listed())} refreshes, expected only the accepted one"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
