"""instance-refresh-replaces-in-service-instances-before-the-warm-pool."""

from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "instance-refresh-replaces-in-service-instances-before-the-warm-pool"
GROUP = "instance-refresh"
SERVICES = ["autoscaling", "ec2"]

_TYPE = "t3.micro"
_IMAGE = "resolve:ssm:/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"
_GONE = ("InvalidVpcID.NotFound", "InvalidSubnetID.NotFound",
         "InvalidLaunchTemplateId.NotFound", "InvalidLaunchTemplateName.NotFoundException")
_ENDED = ("Successful", "Failed", "Cancelled", "RollbackSuccessful", "RollbackFailed")


def _until(read, ok, what: str, limit_s: float, pause_s: float = 2.0):
    """Re-read until ``ok`` holds on the answer; raise naming ``what`` with the last answer."""
    stop = time.monotonic() + limit_s
    while True:
        seen = read()
        if ok(seen):
            return seen
        if time.monotonic() > stop:
            raise AssertionError(f"{what}: not reached in {limit_s:.0f}s, last read {seen!r}")
        time.sleep(pause_s)


def _undo(fn):
    """A cleanup step that treats only the resource's own not-found codes as already done."""
    def step() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in _GONE:
                raise
    return step


def _marks(kind: str) -> list[dict]:
    return [{"ResourceType": kind, "Tags": [{"Key": "sim2real", "Value": CHECK}]}]


def _zone(ec2) -> str:
    """An available zone that offers the instance size."""
    offered = {o["Location"] for o in ec2.describe_instance_type_offerings(
        LocationType="availability-zone",
        Filters=[{"Name": "instance-type", "Values": [_TYPE]}])["InstanceTypeOfferings"]}
    zones = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]},
                 {"Name": "zone-type", "Values": ["availability-zone"]}])["AvailabilityZones"]
        if z["ZoneName"] in offered)
    assert zones, f"no available zone offers {_TYPE}; offered {sorted(offered)!r}"
    return zones[0]


def _template_data(generation: str) -> dict:
    return {"ImageId": _IMAGE, "InstanceType": _TYPE,
            "TagSpecifications": [{"ResourceType": "instance", "Tags": [
                {"Key": "sim2real", "Value": CHECK}, {"Key": "generation", "Value": generation}]}]}


def _drop_group(ctx, name: str) -> None:
    """Force-delete the group with its warm pool, then wait until EC2 holds none of it."""
    scaling, ec2 = ctx.client("autoscaling"), ctx.client("ec2")
    try:
        scaling.delete_auto_scaling_group(AutoScalingGroupName=name, ForceDelete=True)
    except ClientError as exc:
        err = exc.response["Error"]
        if err["Code"] != "ValidationError" or "not found" not in err.get("Message", ""):
            raise

    def leftover():
        groups = scaling.describe_auto_scaling_groups(
            AutoScalingGroupNames=[name])["AutoScalingGroups"]
        alive = [i["InstanceId"] for r in ec2.describe_instances(Filters=[
            {"Name": "tag:aws:autoscaling:groupName", "Values": [name]},
            {"Name": "instance-state-name",
             "Values": ["pending", "running", "stopping", "stopped", "shutting-down"]},
        ])["Reservations"] for i in r["Instances"]]
        return len(groups), alive

    _until(leftover, lambda s: s == (0, []), f"group {name} fully removed", 900.0, 10.0)


def _members(scaling, name: str) -> tuple[list, list]:
    """(InService instance ids, warmed instance ids) of the group."""
    group = scaling.describe_auto_scaling_groups(
        AutoScalingGroupNames=[name])["AutoScalingGroups"][0]
    live = sorted(i["InstanceId"] for i in group["Instances"] if i["LifecycleState"] == "InService")
    if len(live) != len(group["Instances"]):
        live = []
    pool = scaling.describe_warm_pool(AutoScalingGroupName=name).get("Instances", [])
    warm = sorted(i["InstanceId"] for i in pool if i["LifecycleState"] == "Warmed:Running")
    if len(warm) != len(pool):
        warm = []
    return live, warm


def _launch_activity(scaling, name: str, instance_id: str) -> dict:
    """The group's one successful scaling activity that launched ``instance_id``."""
    found = [a for page in scaling.get_paginator("describe_scaling_activities").paginate(
                 AutoScalingGroupName=name)
             for a in page["Activities"]
             if a["Description"].startswith("Launching") and instance_id in a["Description"]]
    assert len(found) == 1 and found[0]["StatusCode"] == "Successful", (
        f"launch activities for the refreshed instance: "
        f"{[(a['Description'].split(':')[0], a['StatusCode']) for a in found]!r}")
    return found[0]


@tags("axis:happy-path", "cap:c4", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """An instance refresh on a group with a warm pool finishes its InService instances before it
    starts on the warm pool, and leaves both on the new template version EC2 launched them from.

    Reference: https://docs.aws.amazon.com/autoscaling/ec2/userguide/ec2-auto-scaling-warm-pools.html
    """
    ec2, scaling = ctx.client("ec2"), ctx.client("autoscaling")
    zone = _zone(ec2)

    vpc_id = ec2.create_vpc(CidrBlock="10.75.0.0/16",
                            TagSpecifications=_marks("vpc"))["Vpc"]["VpcId"]
    ctx.on_cleanup(_undo(lambda: ec2.delete_vpc(VpcId=vpc_id)))
    assert re.fullmatch(r"vpc-[0-9a-f]+", vpc_id), f"CreateVpc returned id {vpc_id!r}"
    subnet = ec2.create_subnet(VpcId=vpc_id, CidrBlock="10.75.1.0/24", AvailabilityZone=zone,
                               TagSpecifications=_marks("subnet"))["Subnet"]["SubnetId"]
    ctx.on_cleanup(_undo(lambda: ec2.delete_subnet(SubnetId=subnet)))
    assert re.fullmatch(r"subnet-[0-9a-f]+", subnet), f"CreateSubnet returned id {subnet!r}"

    lt_name = ctx.unique_name("sim2real-xsvc-refresh-")
    lt_id = ec2.create_launch_template(
        LaunchTemplateName=lt_name, LaunchTemplateData=_template_data("1"),
        TagSpecifications=_marks("launch-template"))["LaunchTemplate"]["LaunchTemplateId"]
    ctx.on_cleanup(_undo(lambda: ec2.delete_launch_template(LaunchTemplateName=lt_name)))
    assert re.fullmatch(r"lt-[0-9a-f]+", lt_id), f"CreateLaunchTemplate returned id {lt_id!r}"

    name = ctx.unique_name("sim2real-xsvc-refresh-")
    ctx.on_cleanup(lambda: _drop_group(ctx, name))
    scaling.create_auto_scaling_group(
        AutoScalingGroupName=name, MinSize=1, MaxSize=1, DesiredCapacity=1,
        LaunchTemplate={"LaunchTemplateId": lt_id, "Version": "$Latest"},
        VPCZoneIdentifier=subnet, HealthCheckGracePeriod=0,
        Tags=[{"ResourceId": name, "ResourceType": "auto-scaling-group", "Key": "sim2real",
               "Value": CHECK, "PropagateAtLaunch": True}])
    scaling.put_warm_pool(AutoScalingGroupName=name, MinSize=1, PoolState="Running")

    old_live, old_warm = _until(lambda: _members(scaling, name),
                                lambda m: len(m[0]) == 1 and len(m[1]) == 1,
                                f"group {name} holds one InService and one warmed instance",
                                600.0, 5.0)
    assert all(re.fullmatch(r"i-[0-9a-f]+", i) for i in old_live + old_warm), (
        f"the group reports instance ids {old_live + old_warm!r}")

    version = ec2.create_launch_template_version(
        LaunchTemplateId=lt_id, SourceVersion="1",
        LaunchTemplateData=_template_data("2"))["LaunchTemplateVersion"]["VersionNumber"]
    assert version == 2, f"the second template version is numbered {version!r}"

    refresh_id = scaling.start_instance_refresh(
        AutoScalingGroupName=name,
        Preferences={"MinHealthyPercentage": 0, "MaxHealthyPercentage": 100,
                     "InstanceWarmup": 0, "SkipMatching": False})["InstanceRefreshId"]
    assert re.fullmatch(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}",
                        refresh_id), f"StartInstanceRefresh returned id {refresh_id!r}"

    progress: list[tuple] = []

    def refresh_state() -> dict:
        found = scaling.describe_instance_refreshes(
            AutoScalingGroupName=name, InstanceRefreshIds=[refresh_id])["InstanceRefreshes"]
        assert len(found) == 1, f"refresh describes {len(found)} times"
        details = found[0].get("ProgressDetails", {})
        progress.append((details.get("LivePoolProgress", {}).get("PercentageComplete"),
                         details.get("WarmPoolProgress", {}).get("PercentageComplete")))
        return found[0]

    final = _until(refresh_state, lambda r: r["Status"] in _ENDED,
                   f"refresh of group {name} ends", 1200.0, 3.0)
    assert final["Status"] == "Successful", (
        f"the refresh ended {final['Status']!r}: {final.get('StatusReason')!r}")
    early_warm = [p for p in progress if (p[1] or 0) > 0 and p[0] != 100]
    assert not early_warm, (
        f"warm pool progress began before the InService instances were done: {early_warm!r}")
    assert progress[-1] == (100, 100), f"the finished refresh reports progress {progress[-1]!r}"

    new_live, new_warm = _until(lambda: _members(scaling, name),
                                lambda m: len(m[0]) == 1 and len(m[1]) == 1,
                                f"group {name} settles after the refresh", 300.0, 5.0)
    assert not set(new_live + new_warm) & set(old_live + old_warm), (
        f"instances kept through the refresh: {sorted(set(new_live + new_warm) & set(old_live + old_warm))!r}")

    described = {i["InstanceId"]: i for r in ec2.describe_instances(
        InstanceIds=new_live + new_warm)["Reservations"] for i in r["Instances"]}
    generations = {iid: {t["Key"]: t["Value"] for t in inst.get("Tags", [])}.get("generation")
                   for iid, inst in described.items()}
    assert sorted(generations.values()) == ["2", "2"], (
        f"EC2 reports the refreshed instances' template generation as {generations!r}")
    live_done = _launch_activity(scaling, name, new_live[0])["EndTime"]
    warm_start = _launch_activity(scaling, name, new_warm[0])["StartTime"]
    assert live_done <= warm_start, (
        f"the warm pool replacement's launch began at {warm_start!r}, before the InService "
        f"replacement's launch finished at {live_done!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
