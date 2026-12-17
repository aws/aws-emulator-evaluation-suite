"""warm-pool-min-size-holds-an-instance-beyond-max-minus-desired."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "warm-pool-min-size-holds-an-instance-beyond-max-minus-desired"
GROUP = "warm-pools"
SERVICES = ["autoscaling"]

_TAG = {"Key": "sim2real", "Value": CHECK}
_AMI_PARAM = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"
_TYPE = "t3.micro"
# Launching, booting and stopping a warm pool instance takes minutes.
_LAUNCH_WAIT_S = 600


def _teardown(undo, *not_found: str):
    """A cleanup that runs ``undo()``; only the named not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _poll(read, done, what: str, budget_s: float):
    """Read until ``done(value)``; raise naming ``what`` and the last value on timeout."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached in {budget_s:.0f} s; last read {value!r}")
        time.sleep(2)


def _private_subnet(ctx, ec2) -> str:
    """A subnet, in a tagged VPC of the check's own, in a zone that offers the instance type."""
    offered = {o["Location"] for o in ec2.describe_instance_type_offerings(
        LocationType="availability-zone",
        Filters=[{"Name": "instance-type", "Values": [_TYPE]}])["InstanceTypeOfferings"]}
    zones = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]}])["AvailabilityZones"]
        if z["ZoneName"] in offered)
    assert zones, f"no available zone offers {_TYPE}; offered in {sorted(offered)!r}"
    vpc = ec2.create_vpc(
        CidrBlock="10.74.0.0/16",
        TagSpecifications=[{"ResourceType": "vpc", "Tags": [_TAG]}],
    )["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_vpc(VpcId=vpc), "InvalidVpcID.NotFound"))
    subnet = ec2.create_subnet(
        VpcId=vpc, CidrBlock="10.74.2.0/24", AvailabilityZone=zones[0],
        TagSpecifications=[{"ResourceType": "subnet", "Tags": [_TAG]}],
    )["Subnet"]["SubnetId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_subnet(SubnetId=subnet), "InvalidSubnetID.NotFound"))
    return subnet


def _group_instances(asg, name: str) -> list[dict]:
    groups = asg.describe_auto_scaling_groups(AutoScalingGroupNames=[name])["AutoScalingGroups"]
    return groups[0]["Instances"] if groups else []


def _pool(asg, name: str) -> dict:
    """The whole DescribeWarmPool answer, its instance pages joined."""
    first = asg.describe_warm_pool(AutoScalingGroupName=name)
    instances = list(first.get("Instances", []))
    token = first.get("NextToken")
    while token:
        page = asg.describe_warm_pool(AutoScalingGroupName=name, NextToken=token)
        instances += page.get("Instances", [])
        token = page.get("NextToken")
    return {"config": first.get("WarmPoolConfiguration", {}), "instances": instances}


def _gone(ec2, ids: list[str], budget_s: float) -> None:
    """Wait until EC2 reports every instance in ``ids`` terminated."""
    if not ids:
        return
    _poll(lambda: sorted(i["State"]["Name"] for r in ec2.describe_instances(InstanceIds=ids)
                         ["Reservations"] for i in r["Instances"]),
          lambda states: states and all(s == "terminated" for s in states),
          "every instance terminated", budget_s)


def _remove(asg, ec2, name: str) -> None:
    """Force-delete the group and wait until it and every instance it held are gone."""
    seen = [i["InstanceId"] for i in _group_instances(asg, name)]
    try:
        seen += [i["InstanceId"] for i in _pool(asg, name)["instances"]]
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ValidationError":
            raise
    try:
        asg.delete_auto_scaling_group(AutoScalingGroupName=name, ForceDelete=True)
    except ClientError as exc:
        if not (exc.response["Error"]["Code"] == "ValidationError" and "not found" in str(exc)):
            raise
    _poll(lambda: asg.describe_auto_scaling_groups(AutoScalingGroupNames=[name])["AutoScalingGroups"],
          lambda groups: groups == [], f"group {name} deleted", 600)
    _gone(ec2, seen, 300)


@tags("axis:happy-path", "cap:c4", "concern:data-plane", "plane:data", "dp:api")
def run(ctx) -> None:
    """With MaxSize equal to DesiredCapacity the warm pool's computed size is 0, yet MinSize 1 keeps
    one stopped instance in it; setting MinSize back to 0 drains it while the group keeps its own.

    Reference: https://docs.aws.amazon.com/autoscaling/ec2/userguide/examples-warm-pools-aws-cli.html
    """
    asg = ctx.client("autoscaling")
    ec2 = ctx.client("ec2")
    ssm = ctx.client("ssm")

    subnet = _private_subnet(ctx, ec2)
    image = ssm.get_parameter(Name=_AMI_PARAM)["Parameter"]["Value"]
    lt_name = ctx.unique_name("sim2real-lt-")
    ec2.create_launch_template(
        LaunchTemplateName=lt_name,
        LaunchTemplateData={"ImageId": image, "InstanceType": _TYPE},
        TagSpecifications=[{"ResourceType": "launch-template", "Tags": [_TAG]}],
    )
    ctx.on_cleanup(_teardown(lambda: ec2.delete_launch_template(LaunchTemplateName=lt_name),
                             "InvalidLaunchTemplateName.NotFoundException"))

    group = ctx.unique_name("sim2real-asg-")
    asg.create_auto_scaling_group(
        AutoScalingGroupName=group, MinSize=1, MaxSize=1, DesiredCapacity=1,
        LaunchTemplate={"LaunchTemplateName": lt_name, "Version": "$Latest"},
        VPCZoneIdentifier=subnet,
        Tags=[{**_TAG, "PropagateAtLaunch": True}],
    )
    ctx.on_cleanup(lambda: _remove(asg, ec2, group))

    serving = _poll(lambda: _group_instances(asg, group),
                    lambda xs: len(xs) == 1 and xs[0]["LifecycleState"] == "InService",
                    "one InService group instance", _LAUNCH_WAIT_S)
    serving_id = serving[0]["InstanceId"]

    asg.put_warm_pool(AutoScalingGroupName=group, MinSize=1, PoolState="Stopped")
    pool = _poll(lambda: _pool(asg, group),
                 lambda p: [i["LifecycleState"] for i in p["instances"]] == ["Warmed:Stopped"],
                 "one Warmed:Stopped warm pool instance", _LAUNCH_WAIT_S)
    assert pool["config"].get("MinSize") == 1, f"warm pool configuration reads {pool['config']!r}"
    assert "MaxGroupPreparedCapacity" not in pool["config"], (
        f"no MaxGroupPreparedCapacity was set, yet the configuration reads {pool['config']!r}"
    )
    warm_id = pool["instances"][0]["InstanceId"]
    assert warm_id != serving_id, "the warm pool reports the group's own InService instance"
    state = ec2.describe_instances(InstanceIds=[warm_id])["Reservations"][0]["Instances"][0]
    assert state["State"]["Name"] == "stopped", (
        f"EC2 reports the Warmed:Stopped instance as {state['State']['Name']!r}"
    )

    asg.put_warm_pool(AutoScalingGroupName=group, MinSize=0, PoolState="Stopped")
    drained = _poll(lambda: _pool(asg, group), lambda p: p["instances"] == [],
                    "an empty warm pool after MinSize 0", _LAUNCH_WAIT_S)
    assert drained["config"].get("MinSize") == 0, f"warm pool configuration reads {drained['config']!r}"
    _gone(ec2, [warm_id], 300)
    still = [(i["InstanceId"] == serving_id, i["LifecycleState"]) for i in _group_instances(asg, group)]
    assert still == [(True, "InService")], f"the group's own instance changed while the pool drained: {still!r}"

    _remove(asg, ec2, group)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
