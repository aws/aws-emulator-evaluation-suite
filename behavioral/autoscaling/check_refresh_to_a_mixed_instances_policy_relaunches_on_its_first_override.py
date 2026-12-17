"""refresh-to-a-mixed-instances-policy-relaunches-on-its-first-override."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "refresh-to-a-mixed-instances-policy-relaunches-on-its-first-override"
GROUP = "instance-refresh"
SERVICES = ["autoscaling"]

_AMI_PARAM = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"
_TEMPLATE_TYPE = "t3.micro"
_PREFERRED = "t3.small"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _wait_for(read, done, *, budget_s: float, what: str):
    """Read until ``done(value)`` holds; raise naming ``what`` and the last value at the deadline."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} did not happen within {budget_s:.0f}s; last read {value!r}")
        time.sleep(2)


def _network_delete(fn, *, attempts: int = 8) -> None:
    """Delete a subnet or VPC, backing off while a terminated instance's interface lets go."""
    for attempt in range(attempts):
        try:
            fn()
            return
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "DependencyViolation" or attempt == attempts - 1:
                raise
            time.sleep(min(2 ** attempt, 20))


def _groups(asg, name: str) -> list:
    return asg.describe_auto_scaling_groups(AutoScalingGroupNames=[name])["AutoScalingGroups"]


def _remove_group(asg, name: str) -> None:
    """Force-delete the group, which also ends a refresh, and wait until it is gone."""
    if not _groups(asg, name):
        return
    asg.delete_auto_scaling_group(AutoScalingGroupName=name, ForceDelete=True)
    _wait_for(lambda: _groups(asg, name), lambda g: g == [], budget_s=900,
              what="the Auto Scaling group being deleted")


def _in_service(asg, name: str) -> list:
    return [i for i in _groups(asg, name)[0]["Instances"] if i["LifecycleState"] == "InService"]


@tags("axis:happy-path", "cap:c1", "cap:c4", "concern:representation", "plane:control")
def run(ctx) -> None:
    """An instance refresh whose desired configuration is a MixedInstancesPolicy replaces the
    group's instance with one of the first override type and leaves that policy on the group.

    Reference: https://docs.aws.amazon.com/autoscaling/ec2/APIReference/API_StartInstanceRefresh.html
    Reference: https://docs.aws.amazon.com/autoscaling/ec2/userguide/instance-refresh-overview.html
    """
    asg = ctx.client("autoscaling")
    ec2 = ctx.client("ec2")
    ssm = ctx.client("ssm")
    label = [{"Key": "sim2real", "Value": CHECK}]

    vpc = ec2.create_vpc(CidrBlock="10.66.0.0/16",
                         TagSpecifications=[{"ResourceType": "vpc", "Tags": label}])["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda: _network_delete(lambda: ec2.delete_vpc(VpcId=vpc)),
                             "InvalidVpcID.NotFound"))
    offers = ec2.describe_instance_type_offerings(
        LocationType="availability-zone",
        Filters=[{"Name": "instance-type", "Values": [_TEMPLATE_TYPE, _PREFERRED]}],
    )["InstanceTypeOfferings"]
    both = {o["Location"] for o in offers if o["InstanceType"] == _TEMPLATE_TYPE} & {
        o["Location"] for o in offers if o["InstanceType"] == _PREFERRED}
    zones = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]}])["AvailabilityZones"]
        if z["ZoneName"] in both)
    assert zones, f"no available zone offers both {_TEMPLATE_TYPE} and {_PREFERRED}"
    subnet = ec2.create_subnet(VpcId=vpc, CidrBlock="10.66.1.0/24", AvailabilityZone=zones[0],
                               TagSpecifications=[{"ResourceType": "subnet", "Tags": label}],
                               )["Subnet"]["SubnetId"]
    ctx.on_cleanup(_teardown(lambda: _network_delete(lambda: ec2.delete_subnet(SubnetId=subnet)),
                             "InvalidSubnetID.NotFound"))

    image = ssm.get_parameter(Name=_AMI_PARAM)["Parameter"]["Value"]
    template = ctx.unique_name("sim2real-mixref-lt-")
    ec2.create_launch_template(
        LaunchTemplateName=template,
        LaunchTemplateData={"ImageId": image, "InstanceType": _TEMPLATE_TYPE},
        TagSpecifications=[{"ResourceType": "launch-template", "Tags": label}])
    ctx.on_cleanup(_teardown(lambda: ec2.delete_launch_template(LaunchTemplateName=template),
                             "InvalidLaunchTemplateName.NotFoundException"))

    name = ctx.unique_name("sim2real-mixref-")
    asg.create_auto_scaling_group(
        AutoScalingGroupName=name,
        LaunchTemplate={"LaunchTemplateName": template, "Version": "$Latest"},
        MinSize=1, MaxSize=2, DesiredCapacity=1, VPCZoneIdentifier=subnet,
        Tags=[{"Key": "sim2real", "Value": CHECK, "PropagateAtLaunch": True}])
    ctx.on_cleanup(lambda: _remove_group(asg, name))

    first = _wait_for(lambda: _in_service(asg, name), lambda i: len(i) == 1, budget_s=600,
                      what="the first instance reaching InService")[0]
    assert first["InstanceType"] == _TEMPLATE_TYPE, (
        f"the template launched {first['InstanceType']!r}, expected {_TEMPLATE_TYPE!r}")

    policy = {
        "LaunchTemplate": {
            "LaunchTemplateSpecification": {"LaunchTemplateName": template, "Version": "$Latest"},
            "Overrides": [{"InstanceType": _PREFERRED}, {"InstanceType": _TEMPLATE_TYPE}],
        },
        "InstancesDistribution": {
            "OnDemandAllocationStrategy": "prioritized",
            "OnDemandBaseCapacity": 1,
            "OnDemandPercentageAboveBaseCapacity": 100,
            "SpotAllocationStrategy": "price-capacity-optimized",
        },
    }
    refresh = asg.start_instance_refresh(
        AutoScalingGroupName=name,
        DesiredConfiguration={"MixedInstancesPolicy": policy},
        Preferences={"MinHealthyPercentage": 0, "InstanceWarmup": 0, "SkipMatching": False},
    )["InstanceRefreshId"]

    def status():
        found = asg.describe_instance_refreshes(
            AutoScalingGroupName=name, InstanceRefreshIds=[refresh])["InstanceRefreshes"]
        return found[0] if found else {}

    done = _wait_for(status, lambda r: r.get("Status") == "Successful", budget_s=1200,
                     what="the instance refresh succeeding")
    echoed = done["DesiredConfiguration"]["MixedInstancesPolicy"]["LaunchTemplate"]["Overrides"]
    assert [o["InstanceType"] for o in echoed] == [_PREFERRED, _TEMPLATE_TYPE], (
        f"the refresh records overrides {echoed!r}")

    group = _groups(asg, name)[0]
    assert "LaunchTemplate" not in group, (
        f"the group still names a top-level launch template: {group.get('LaunchTemplate')!r}")
    applied = group["MixedInstancesPolicy"]
    assert [o["InstanceType"] for o in applied["LaunchTemplate"]["Overrides"]] == [
        _PREFERRED, _TEMPLATE_TYPE], f"the group's overrides are {applied['LaunchTemplate']!r}"
    dist = applied["InstancesDistribution"]
    assert (dist["OnDemandAllocationStrategy"], dist["OnDemandBaseCapacity"]) == ("prioritized", 1), (
        f"the group's distribution is {dist!r}")

    now = _in_service(asg, name)
    assert len(now) == 1, f"{len(now)} instances in service after the refresh, expected 1"
    assert now[0]["InstanceId"] != first["InstanceId"], "the refresh kept the original instance"
    launched = ec2.describe_instances(InstanceIds=[now[0]["InstanceId"]])["Reservations"][0][
        "Instances"][0]
    assert launched["InstanceType"] == _PREFERRED, (
        f"the replacement runs {launched['InstanceType']!r}, expected the first override {_PREFERRED!r}")
    assert "InstanceLifecycle" not in launched, (
        f"the base-capacity instance is {launched['InstanceLifecycle']!r}, expected on-demand")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
