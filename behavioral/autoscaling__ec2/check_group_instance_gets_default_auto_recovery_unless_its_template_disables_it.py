"""group-instance-gets-default-auto-recovery-unless-its-template-disables-it."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "group-instance-gets-default-auto-recovery-unless-its-template-disables-it"
GROUP = "maintenance-options"
SERVICES = ["autoscaling", "ec2"]

_TYPE = "t3.micro"


def _until(what, read, *, budget_s):
    """The first truthy ``read()``; a timeout raises naming ``what``."""
    deadline = time.monotonic() + budget_s
    last = None
    while True:
        last = read()
        if last:
            return last
        if time.monotonic() > deadline:
            raise AssertionError(f"{what}: nothing within {budget_s:.0f}s; last read {last!r}")
        time.sleep(2)


def _bounded(ctx, wanted):
    left = ctx.time_left()
    return wanted if left is None else max(5.0, min(wanted, left - 120.0))


def _image(ec2):
    listed = ec2.describe_images(
        Owners=["amazon"],
        Filters=[{"Name": "name", "Values": ["al2023-ami-2023.*-kernel-*-x86_64"]},
                 {"Name": "state", "Values": ["available"]}],
    )["Images"]
    assert listed, "no Amazon-owned AL2023 x86_64 image is listed in this region"
    return max(listed, key=lambda i: i["CreationDate"])["ImageId"]


def _subnet(ec2, net):
    zones = {o["Location"] for o in ec2.describe_instance_type_offerings(
        LocationType="availability-zone",
        Filters=[{"Name": "instance-type", "Values": [_TYPE]}])["InstanceTypeOfferings"]}
    ok = [z for z in net.availability_zones if z in zones]
    assert ok, f"the network has no zone offering {_TYPE}; offered in {sorted(zones)!r}"
    return net.subnets[ok[0]]


def _instance(ec2, instance_id):
    rows = [i for r in ec2.describe_instances(InstanceIds=[instance_id])["Reservations"]
            for i in r["Instances"]]
    assert len(rows) == 1, f"describe_instances returned {len(rows)} entries for one id"
    return rows[0]


def _members(asg, name):
    return [i for g in asg.describe_auto_scaling_groups(AutoScalingGroupNames=[name])["AutoScalingGroups"]
            for i in g["Instances"] if i["LifecycleState"] == "InService"]


def _delete_group(asg, ec2, name, budget_s):
    """Force-delete the group and wait for it and its instances to be gone."""
    listed = asg.describe_auto_scaling_groups(AutoScalingGroupNames=[name])["AutoScalingGroups"]
    if not listed:
        return
    ids = [i["InstanceId"] for i in listed[0]["Instances"]]
    if listed[0].get("Status") != "Delete in progress":
        asg.delete_auto_scaling_group(AutoScalingGroupName=name, ForceDelete=True)
    _until("group gone", lambda: not asg.describe_auto_scaling_groups(
        AutoScalingGroupNames=[name])["AutoScalingGroups"], budget_s=budget_s)
    for iid in ids:
        _until("member terminated", lambda i=iid: _instance(ec2, i)["State"]["Name"] == "terminated",
               budget_s=budget_s)


def _delete_template(ec2, template_id):
    try:
        ec2.delete_launch_template(LaunchTemplateId=template_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "InvalidLaunchTemplateId.NotFound":
            raise


@tags("axis:happy-path", "cap:c1", "cap:c4", "concern:representation", "plane:control")
def run(ctx) -> None:
    """An instance a group launches from a template with no maintenance options gets simplified
    automatic recovery at its default, and the replacement launched once the group follows a template
    version that sets AutoRecovery to disabled carries disabled.

    Reference: https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/instance-configuration-recovery.html
    """
    ec2 = ctx.client("ec2")
    asg = ctx.client("autoscaling")
    net = ctx.network()
    name = ctx.unique_name("sim2real-xsvc-asgar-")

    subnet = _subnet(ec2, net)
    base = {
        "ImageId": _image(ec2),
        "InstanceType": _TYPE,
        "NetworkInterfaces": [{"DeviceIndex": 0, "AssociatePublicIpAddress": False,
                               "Groups": [net.security_group_id], "DeleteOnTermination": True}],
        "TagSpecifications": [{"ResourceType": "volume", "Tags": [{"Key": "sim2real", "Value": name}]}],
    }
    made = ec2.create_launch_template(
        LaunchTemplateName=name, LaunchTemplateData=base,
        TagSpecifications=[{"ResourceType": "launch-template",
                            "Tags": [{"Key": "sim2real", "Value": name}]}],
    )["LaunchTemplate"]
    template_id = made["LaunchTemplateId"]
    ctx.on_cleanup(lambda t=template_id: _delete_template(ec2, t))
    assert template_id.startswith("lt-"), f"launch template id has an unexpected form: {template_id!r}"

    asg.create_auto_scaling_group(
        AutoScalingGroupName=name,
        LaunchTemplate={"LaunchTemplateId": template_id, "Version": "$Latest"},
        MinSize=1, MaxSize=1, DesiredCapacity=1, VPCZoneIdentifier=subnet,
        Tags=[{"Key": "sim2real", "Value": name, "PropagateAtLaunch": True,
               "ResourceId": name, "ResourceType": "auto-scaling-group"}],
    )
    ctx.on_cleanup(lambda: _delete_group(asg, ec2, name, _bounded(ctx, 900.0)))

    first = _until("one in-service instance", lambda: _members(asg, name), budget_s=_bounded(ctx, 600.0))
    assert len(first) == 1, f"{len(first)} instances in service, expected 1"
    first_id = first[0]["InstanceId"]
    assert first_id.startswith("i-"), f"instance id has an unexpected form: {first_id!r}"
    assert first[0]["LaunchTemplate"]["Version"] == "1", (
        f"the first instance came from template version {first[0]['LaunchTemplate']['Version']!r}")
    one = _instance(ec2, first_id)
    assert one["MaintenanceOptions"]["AutoRecovery"] == "default", (
        f"a template without maintenance options launched AutoRecovery "
        f"{one['MaintenanceOptions'].get('AutoRecovery')!r}")

    version = ec2.create_launch_template_version(
        LaunchTemplateId=template_id, SourceVersion="1",
        LaunchTemplateData={"MaintenanceOptions": {"AutoRecovery": "disabled"}},
    )["LaunchTemplateVersion"]
    assert version["VersionNumber"] == 2, f"the new template version is {version['VersionNumber']!r}"
    assert version["LaunchTemplateData"]["MaintenanceOptions"] == {"AutoRecovery": "disabled"}, (
        f"version 2 stores maintenance options {version['LaunchTemplateData'].get('MaintenanceOptions')!r}")

    asg.terminate_instance_in_auto_scaling_group(InstanceId=first_id, ShouldDecrementDesiredCapacity=False)
    _until("the first instance terminated",
           lambda: _instance(ec2, first_id)["State"]["Name"] == "terminated", budget_s=_bounded(ctx, 600.0))

    second = _until("a replacement in service", lambda: [
        m for m in _members(asg, name) if m["InstanceId"] != first_id], budget_s=_bounded(ctx, 900.0))
    assert len(second) == 1, f"{len(second)} replacements in service, expected 1"
    second_id = second[0]["InstanceId"]
    assert second_id.startswith("i-"), f"replacement id has an unexpected form: {second_id!r}"
    assert second[0]["LaunchTemplate"]["Version"] == "2", (
        f"the replacement came from template version {second[0]['LaunchTemplate']['Version']!r}")
    two = _instance(ec2, second_id)
    assert two["MaintenanceOptions"]["AutoRecovery"] == "disabled", (
        f"the replacement from the disabling version reports AutoRecovery "
        f"{two['MaintenanceOptions'].get('AutoRecovery')!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
