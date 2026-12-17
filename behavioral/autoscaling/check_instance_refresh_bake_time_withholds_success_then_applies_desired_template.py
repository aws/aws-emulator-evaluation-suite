"""instance-refresh-bake-time-withholds-success-then-applies-desired-template."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "instance-refresh-bake-time-withholds-success-then-applies-desired-template"
GROUP = "instance-refresh"
SERVICES = ["autoscaling"]

BAKE_S = 120
LAUNCH_BUDGET_S = 420
REFRESH_BUDGET_S = 900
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
    vpc = ec2.create_vpc(CidrBlock="10.61.0.0/16", TagSpecifications=spec("vpc"))["Vpc"]["VpcId"]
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
        VpcId=vpc, CidrBlock="10.61.4.0/24", AvailabilityZone=zones[0],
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


def _members(asg, group: str) -> list:
    found = asg.describe_auto_scaling_groups(AutoScalingGroupNames=[group])["AutoScalingGroups"]
    assert len(found) == 1, f"describing the group returned {len(found)} groups"
    return found[0]["Instances"]


# timing:real-time — cooldown: 120 s https://docs.aws.amazon.com/autoscaling/ec2/userguide/check-status-instance-refresh.html
@tags("axis:happy-path", "cap:c4", "concern:negative-classes", "concern:representation", "plane:control", "timing:real-time")
def run(ctx) -> None:
    """After a refresh has replaced the group's instance it stays active for its bake time, refusing
    a new refresh, then ends Successful with the group and instance on the desired template version.

    Reference: https://docs.aws.amazon.com/autoscaling/ec2/userguide/check-status-instance-refresh.html
    """
    ec2 = ctx.client("ec2")
    asg = ctx.client("autoscaling")
    ami = ctx.client("ssm").get_parameter(Name=_AMI_PARAM)["Parameter"]["Value"]
    subnet = _network(ctx, ec2)

    lt_name = ctx.unique_name("sim2real-behav-bake-lt-")
    lt_id = ec2.create_launch_template(
        LaunchTemplateName=lt_name,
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
    second = ec2.create_launch_template_version(
        LaunchTemplateId=lt_id,
        SourceVersion="1",
        LaunchTemplateData={"MetadataOptions": {"HttpTokens": "required"}},
    )["LaunchTemplateVersion"]["VersionNumber"]
    assert second == 2, f"the new launch template version is {second!r}, expected 2"

    group = ctx.unique_name("sim2real-behav-bake-asg-")
    asg.create_auto_scaling_group(
        AutoScalingGroupName=group,
        MinSize=1,
        MaxSize=1,
        DesiredCapacity=1,
        HealthCheckGracePeriod=0,
        LaunchTemplate={"LaunchTemplateId": lt_id, "Version": "1"},
        VPCZoneIdentifier=subnet,
        Tags=[{"Key": "sim2real", "Value": CHECK, "PropagateAtLaunch": True}],
    )
    ctx.on_cleanup(lambda: _drop_group(asg, group))

    first = _wait(
        lambda: [i for i in _members(asg, group) if i["LifecycleState"] == "InService"],
        lambda live: len(live) == 1,
        "one InService instance",
        LAUNCH_BUDGET_S,
    )[0]["InstanceId"]

    request = {
        "AutoScalingGroupName": group,
        "DesiredConfiguration": {"LaunchTemplate": {"LaunchTemplateId": lt_id, "Version": "2"}},
        "Preferences": {
            "BakeTime": BAKE_S,
            "SkipMatching": True,
            "MinHealthyPercentage": 0,
            "InstanceWarmup": 0,
        },
    }
    refresh_id = asg.start_instance_refresh(**request)["InstanceRefreshId"]

    # The replacement is InService on version 2: what remains of the refresh is its bake time.
    def _replaced(members: list) -> bool:
        return [
            (m["InstanceId"] != first, m["LifecycleState"], m.get("LaunchTemplate", {}).get("Version"))
            for m in members
        ] == [(True, "InService", "2")]

    replaced = _wait(
        lambda: _members(asg, group), _replaced, "a replacement instance InService on version 2",
        LAUNCH_BUDGET_S,
    )[0]["InstanceId"]

    code, message = _error(lambda: asg.start_instance_refresh(**request))
    busy = "An Instance Refresh is already in progress and blocks the execution of this Instance Refresh."
    assert (code, message) == ("InstanceRefreshInProgress", busy), (
        f"a refresh started while the previous one bakes was answered {(code, message)!r}"
    )

    def _refresh(rid: str):
        found = asg.describe_instance_refreshes(
            AutoScalingGroupName=group, InstanceRefreshIds=[rid]
        )["InstanceRefreshes"]
        assert len(found) == 1, f"describing refresh by id returned {len(found)} entries"
        return found[0]

    final = _wait(
        lambda: _refresh(refresh_id), lambda r: r["Status"] in _FINAL, "a final refresh status",
        REFRESH_BUDGET_S,
    )
    assert final["Status"] == "Successful", (
        f"the refresh ended {final['Status']!r} ({final.get('StatusReason')!r}), expected Successful"
    )
    launches = [
        a
        for page in asg.get_paginator("describe_scaling_activities").paginate(
            AutoScalingGroupName=group
        )
        for a in page["Activities"]
        if replaced in a.get("Description", "") and a.get("Description", "").startswith("Launching")
    ]
    assert len(launches) == 1 and launches[0].get("EndTime"), (
        f"expected one finished launch activity for the replacement, got {launches!r}"
    )
    baked = (final["EndTime"] - launches[0]["EndTime"]).total_seconds()
    # elapsed-bound: the bake time is a documented minimum hold after the last replacement
    assert baked >= BAKE_S, (
        f"the refresh completed {baked:.0f}s after the replacement launched, inside its "
        f"{BAKE_S}s bake time"
    )

    members = _members(asg, group)
    assert [(m["InstanceId"], m.get("LaunchTemplate", {}).get("Version")) for m in members] == [
        (replaced, "2")
    ], f"after the refresh the group holds {members!r}, expected only the replacement on version 2"
    template = asg.describe_auto_scaling_groups(AutoScalingGroupNames=[group])[
        "AutoScalingGroups"
    ][0]["LaunchTemplate"]
    assert (template["LaunchTemplateId"] == lt_id, template["Version"]) == (True, "2"), (
        f"after a successful refresh the group points at version {template.get('Version')!r}, "
        "expected '2' of its own template"
    )

    # With the bake over, the identical request is accepted; nothing differs, so nothing is replaced.
    again = asg.start_instance_refresh(**request)["InstanceRefreshId"]
    closing = _wait(
        lambda: _refresh(again), lambda r: r["Status"] in _FINAL, "the repeated refresh's end",
        REFRESH_BUDGET_S,
    )
    assert closing["Status"] == "Successful", (
        f"the repeated refresh ended {closing['Status']!r}, expected Successful"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
