"""override-image-id-replaces-the-template-image-at-launch."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "override-image-id-replaces-the-template-image-at-launch"
GROUP = "mixed-instances"
SERVICES = ["autoscaling"]

_TYPE = "t3.nano"
_FULL = "al2023-ami-2023.*-kernel-6.1-x86_64"
_MINIMAL = "al2023-ami-minimal-2023.*-kernel-6.1-x86_64"


def _newest_image(ec2, pattern):
    """The newest available Amazon-owned image whose name matches ``pattern``."""
    rows = ec2.describe_images(
        Owners=["amazon"],
        Filters=[{"Name": "name", "Values": [pattern]}, {"Name": "state", "Values": ["available"]}],
    )["Images"]
    assert rows, f"no available Amazon-owned image matches {pattern!r} in this region"
    image = max(rows, key=lambda r: r["CreationDate"])["ImageId"]
    assert re.fullmatch(r"ami-[a-z0-9]{1,17}", image), f"image id {image!r} is not of the ami- form"
    return image


def _until(what, read, budget_s):
    """Re-read until ``read`` answers something truthy; raise naming ``what`` past ``budget_s``."""
    deadline = time.monotonic() + budget_s
    while True:
        got = read()
        if got:
            return got
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not seen within {budget_s:.0f}s; last read {got!r}")
        time.sleep(2)


def _cap(ctx, wanted):
    left = ctx.time_left()
    return wanted if left is None else max(5.0, min(wanted, left - 150.0))


def _in_service(asg, name):
    groups = asg.describe_auto_scaling_groups(AutoScalingGroupNames=[name])["AutoScalingGroups"]
    return [i for g in groups for i in g["Instances"] if i["LifecycleState"] == "InService"]


def _instance(ec2, instance_id):
    rows = [i for r in ec2.describe_instances(InstanceIds=[instance_id])["Reservations"]
            for i in r["Instances"]]
    assert len(rows) == 1, f"describe_instances gave {len(rows)} rows for one instance id"
    return rows[0]


def _remove_group(asg, ec2, name, budget_s):
    """Force-delete the group, then wait until it is gone and each of its instances terminated."""
    groups = asg.describe_auto_scaling_groups(AutoScalingGroupNames=[name])["AutoScalingGroups"]
    if not groups:
        return
    members = [i["InstanceId"] for i in groups[0]["Instances"]]
    if groups[0].get("Status") != "Delete in progress":
        asg.delete_auto_scaling_group(AutoScalingGroupName=name, ForceDelete=True)
    _until(f"group {name} gone", lambda: not asg.describe_auto_scaling_groups(
        AutoScalingGroupNames=[name])["AutoScalingGroups"], budget_s)
    for iid in members:
        _until(f"instance of {name} terminated",
               lambda i=iid: _instance(ec2, i)["State"]["Name"] == "terminated", budget_s)


def _remove_template(ec2, template_id):
    try:
        ec2.delete_launch_template(LaunchTemplateId=template_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "InvalidLaunchTemplateId.NotFound":
            raise


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """An ImageId on a mixed instances override is the image the group launches that override
    with, in place of the launch template's image; a twin group without it launches the template's.

    Reference: https://docs.aws.amazon.com/autoscaling/ec2/APIReference/API_LaunchTemplateOverrides.html
    """
    ec2 = ctx.client("ec2")
    asg = ctx.client("autoscaling")
    net = ctx.network()
    base = ctx.unique_name("sim2real-behav-ovimg-")

    template_image = _newest_image(ec2, _FULL)
    override_image = _newest_image(ec2, _MINIMAL)
    assert template_image != override_image, (
        f"the two image families resolved to the same image {template_image!r}")

    offered = {o["Location"] for o in ec2.describe_instance_type_offerings(
        LocationType="availability-zone",
        Filters=[{"Name": "instance-type", "Values": [_TYPE]}])["InstanceTypeOfferings"]}
    zones = [z for z in net.availability_zones if z in offered]
    assert zones, f"no zone of the network offers {_TYPE}; offered in {sorted(offered)!r}"
    subnet = net.subnets[zones[0]]

    template_id = ec2.create_launch_template(
        LaunchTemplateName=base,
        LaunchTemplateData={
            "ImageId": template_image,
            "InstanceType": _TYPE,
            "NetworkInterfaces": [{"DeviceIndex": 0, "AssociatePublicIpAddress": False,
                                   "Groups": [net.security_group_id], "DeleteOnTermination": True}],
            "TagSpecifications": [{"ResourceType": "volume",
                                   "Tags": [{"Key": "sim2real", "Value": base}]}],
        },
        TagSpecifications=[{"ResourceType": "launch-template",
                            "Tags": [{"Key": "sim2real", "Value": base}]}],
    )["LaunchTemplate"]["LaunchTemplateId"]
    ctx.on_cleanup(lambda t=template_id: _remove_template(ec2, t))
    assert re.fullmatch(r"lt-[0-9a-f]{8,17}", template_id), (
        f"launch template id {template_id!r} is not of the lt- form")

    expected = {f"{base}-ovr": override_image, f"{base}-twin": template_image}
    for name, image in expected.items():
        override = {"InstanceType": _TYPE}
        if image == override_image:
            override["ImageId"] = override_image
        asg.create_auto_scaling_group(
            AutoScalingGroupName=name,
            MixedInstancesPolicy={
                "LaunchTemplate": {
                    "LaunchTemplateSpecification": {"LaunchTemplateId": template_id,
                                                    "Version": "1"},
                    "Overrides": [override],
                },
            },
            MinSize=0, MaxSize=1, DesiredCapacity=1, VPCZoneIdentifier=subnet,
            Tags=[{"Key": "sim2real", "Value": name, "PropagateAtLaunch": True,
                   "ResourceId": name, "ResourceType": "auto-scaling-group"}],
        )
        ctx.on_cleanup(lambda n=name: _remove_group(asg, ec2, n, _cap(ctx, 900.0)))

    held = asg.describe_auto_scaling_groups(
        AutoScalingGroupNames=[f"{base}-ovr"])["AutoScalingGroups"][0]
    overrides = held["MixedInstancesPolicy"]["LaunchTemplate"]["Overrides"]
    assert overrides == [{"InstanceType": _TYPE, "ImageId": override_image}], (
        f"the group describes its overrides as {overrides!r}")

    for name, image in expected.items():
        members = _until(f"an in-service instance in {name[-4:]}", lambda n=name: _in_service(asg, n),
                         _cap(ctx, 600.0))
        assert len(members) == 1, f"group {name[-4:]} has {len(members)} in-service instances, not 1"
        member_id = members[0]["InstanceId"]
        assert re.fullmatch(r"i-[0-9a-f]{8,17}", member_id), (
            f"group {name[-4:]} lists an instance id not of the i- form: {member_id!r}")
        launched = _instance(ec2, member_id)
        assert launched["ImageId"] == image, (
            f"group {name[-4:]} launched from image {launched['ImageId']!r}, expected {image!r} "
            f"(template image {template_image!r}, override image {override_image!r})")
        assert launched["InstanceType"] == _TYPE, (
            f"group {name[-4:]} launched type {launched['InstanceType']!r}, expected {_TYPE!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
