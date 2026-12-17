"""group-termination-deletes-only-the-delete-on-termination-volumes."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "group-termination-deletes-only-the-delete-on-termination-volumes"
GROUP = "instance-storage"
SERVICES = ["autoscaling", "ec2"]

_AMI_PARAM = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"
_TYPE = "t3.micro"
_VOL = r"vol-[0-9a-f]{8,17}"


def _gone_ok(undo, *codes):
    """A cleanup that tolerates only the resource's own not-found codes."""

    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes:
                raise

    return run_undo


def _wait_for(read, done, what: str, budget_s: float):
    """Read until ``done(value)``, backing off from 2 s; raise naming ``what`` on timeout."""
    deadline = time.monotonic() + budget_s
    pause = 2.0
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached in {budget_s:.0f} s; last read {value!r}")
        time.sleep(pause)
        pause = min(pause * 1.5, 15.0)


def _volume_code(ec2, volume_id: str):
    """The error DescribeVolumes answers for ``volume_id``, or its state when it still exists."""
    try:
        vols = ec2.describe_volumes(VolumeIds=[volume_id])["Volumes"]
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    return ("present", vols[0]["State"])


def _drop_group(asg, name: str) -> None:
    """Force-delete the group and wait until no read returns it."""
    try:
        asg.delete_auto_scaling_group(AutoScalingGroupName=name, ForceDelete=True)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ValidationError":
            raise
    _wait_for(
        lambda: asg.describe_auto_scaling_groups(AutoScalingGroupNames=[name])["AutoScalingGroups"],
        lambda groups: groups == [], f"group {name} unlisted", 600,
    )


def _drop_kept_volume(ec2, instance_id: str, volume_id: str) -> None:
    """Terminate the instance if it still runs, then delete the volume it leaves behind."""
    ec2.terminate_instances(InstanceIds=[instance_id])
    ec2.get_waiter("instance_terminated").wait(
        InstanceIds=[instance_id], WaiterConfig={"Delay": 2, "MaxAttempts": 300})
    state = _wait_for(lambda: _volume_code(ec2, volume_id),
                      lambda s: s != ("present", "in-use"), f"volume {volume_id} detached", 300)
    if state[0] == "present":
        ec2.delete_volume(VolumeId=volume_id)


@tags("axis:happy-path", "cap:c4", "concern:e2e", "plane:control")
def run(ctx) -> None:
    """When Auto Scaling terminates a group instance, EC2 deletes the root and data volumes marked
    DeleteOnTermination, while a volume marked false stays available, detached and tagged.
    """
    ec2 = ctx.client("ec2")
    asg = ctx.client("autoscaling")
    ami = ctx.client("ssm").get_parameter(Name=_AMI_PARAM)["Parameter"]["Value"]
    assert re.fullmatch(r"ami-[0-9a-f]{8,17}", ami), f"the public AMI parameter held {ami!r}"
    tag = [{"Key": "sim2real", "Value": CHECK}]

    offered = {
        o["Location"]
        for o in ec2.describe_instance_type_offerings(
            LocationType="availability-zone",
            Filters=[{"Name": "instance-type", "Values": [_TYPE]}],
        )["InstanceTypeOfferings"]
    }
    zones = sorted(
        z["ZoneName"]
        for z in ec2.describe_availability_zones(
            Filters=[{"Name": "state", "Values": ["available"]}]
        )["AvailabilityZones"]
        if z["ZoneName"] in offered
    )
    assert zones, f"no available zone offers {_TYPE}; offerings were {sorted(offered)!r}"

    vpc = ec2.create_vpc(
        CidrBlock="10.76.0.0/16", TagSpecifications=[{"ResourceType": "vpc", "Tags": tag}]
    )["Vpc"]["VpcId"]
    ctx.on_cleanup(_gone_ok(lambda: ec2.delete_vpc(VpcId=vpc), "InvalidVpcID.NotFound"))
    assert re.fullmatch(r"vpc-[0-9a-f]{8,17}", vpc), f"vpc id {vpc!r}"
    subnet = ec2.create_subnet(
        VpcId=vpc, CidrBlock="10.76.2.0/24", AvailabilityZone=zones[0],
        TagSpecifications=[{"ResourceType": "subnet", "Tags": tag}],
    )["Subnet"]["SubnetId"]
    ctx.on_cleanup(_gone_ok(lambda: ec2.delete_subnet(SubnetId=subnet), "InvalidSubnetID.NotFound"))
    assert re.fullmatch(r"subnet-[0-9a-f]{8,17}", subnet), f"subnet id {subnet!r}"

    template_id = ec2.create_launch_template(
        LaunchTemplateName=ctx.unique_name("sim2real-xsvc-dotlt-"),
        LaunchTemplateData={
            "ImageId": ami,
            "InstanceType": _TYPE,
            "MetadataOptions": {"HttpTokens": "required"},
            "BlockDeviceMappings": [
                {"DeviceName": "/dev/xvdf",
                 "Ebs": {"VolumeSize": 1, "VolumeType": "gp3", "DeleteOnTermination": True}},
                {"DeviceName": "/dev/xvdg",
                 "Ebs": {"VolumeSize": 1, "VolumeType": "gp3", "DeleteOnTermination": False}},
            ],
            "TagSpecifications": [
                {"ResourceType": "instance", "Tags": tag},
                {"ResourceType": "volume", "Tags": tag},
            ],
        },
        TagSpecifications=[{"ResourceType": "launch-template", "Tags": tag}],
    )["LaunchTemplate"]["LaunchTemplateId"]
    ctx.on_cleanup(_gone_ok(
        lambda: ec2.delete_launch_template(LaunchTemplateId=template_id),
        "InvalidLaunchTemplateId.NotFound",
    ))

    name = ctx.unique_name("sim2real-xsvc-dotasg-")
    ctx.on_cleanup(lambda: _drop_group(asg, name))
    asg.create_auto_scaling_group(
        AutoScalingGroupName=name, MinSize=0, MaxSize=1, DesiredCapacity=1,
        VPCZoneIdentifier=subnet, LaunchTemplate={"LaunchTemplateId": template_id},
        Tags=[{"Key": "sim2real", "Value": CHECK, "PropagateAtLaunch": True}],
    )
    group = _wait_for(
        lambda: asg.describe_auto_scaling_groups(AutoScalingGroupNames=[name])["AutoScalingGroups"],
        lambda g: len(g) == 1 and [i["LifecycleState"] for i in g[0]["Instances"]] == ["InService"],
        "one InService instance", 600,
    )
    instance_id = group[0]["Instances"][0]["InstanceId"]
    assert re.fullmatch(r"i-[0-9a-f]{17}", instance_id), f"group instance id {instance_id!r}"

    described = ec2.describe_instances(InstanceIds=[instance_id])["Reservations"][0]["Instances"][0]
    root = described["RootDeviceName"]
    mapped = {m["DeviceName"]: m["Ebs"] for m in described["BlockDeviceMappings"]}
    assert sorted(mapped) == sorted([root, "/dev/xvdf", "/dev/xvdg"]), (
        f"the group instance maps devices {sorted(mapped)!r}"
    )
    kept = mapped["/dev/xvdg"]["VolumeId"]
    ctx.on_cleanup(_gone_ok(lambda: _drop_kept_volume(ec2, instance_id, kept),
                            "InvalidVolume.NotFound"))
    assert re.fullmatch(_VOL, kept), f"the DeleteOnTermination-false volume id is {kept!r}"
    flags = {dev: ebs["DeleteOnTermination"] for dev, ebs in mapped.items()}
    assert flags == {root: True, "/dev/xvdf": True, "/dev/xvdg": False}, (
        f"DeleteOnTermination per device is {flags!r}"
    )
    doomed = [mapped[root]["VolumeId"], mapped["/dev/xvdf"]["VolumeId"]]
    assert all(re.fullmatch(_VOL, v) for v in doomed) and len({kept, *doomed}) == 3, (
        f"the three mapped volume ids are not three distinct vol- ids: {[kept, *doomed]!r}"
    )

    asg.terminate_instance_in_auto_scaling_group(
        InstanceId=instance_id, ShouldDecrementDesiredCapacity=True)
    ec2.get_waiter("instance_terminated").wait(
        InstanceIds=[instance_id], WaiterConfig={"Delay": 2, "MaxAttempts": 300})

    for volume_id in doomed:
        got = _wait_for(lambda v=volume_id: _volume_code(ec2, v),
                        lambda s: s[0] != "present", f"volume {volume_id} deleted", 300)
        want = ("InvalidVolume.NotFound", f"The volume '{volume_id}' does not exist.")
        assert got == want, (
            f"a DeleteOnTermination volume of the terminated instance reads {got!r}"
        )

    survivor = _wait_for(
        lambda: ec2.describe_volumes(VolumeIds=[kept])["Volumes"][0],
        lambda v: v["State"] == "available", f"volume {kept} available", 300,
    )
    assert survivor["Attachments"] == [], f"the kept volume still lists {survivor['Attachments']!r}"
    assert {"Key": "sim2real", "Value": CHECK} in survivor.get("Tags", []), (
        f"the kept volume lost its launch tags: {survivor.get('Tags')!r}"
    )

    after = _wait_for(
        lambda: asg.describe_auto_scaling_groups(AutoScalingGroupNames=[name])["AutoScalingGroups"][0],
        lambda g: g["Instances"] == [], "group empty", 300,
    )
    assert after["DesiredCapacity"] == 0, (
        f"the decremented group wants {after['DesiredCapacity']!r} instance(s)"
    )

    ec2.delete_volume(VolumeId=kept)
    got = _wait_for(lambda: _volume_code(ec2, kept), lambda s: s[0] != "present",
                    f"volume {kept} deleted", 300)
    want = ("InvalidVolume.NotFound", f"The volume '{kept}' does not exist.")
    assert got == want, (
        f"the kept volume after its delete reads {got!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
