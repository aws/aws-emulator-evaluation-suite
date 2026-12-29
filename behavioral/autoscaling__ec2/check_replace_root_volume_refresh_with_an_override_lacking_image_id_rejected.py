"""replace-root-volume-refresh-with-an-override-lacking-image-id-rejected."""

from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "replace-root-volume-refresh-with-an-override-lacking-image-id-rejected"
GROUP = "instance-refresh"
SERVICES = ['autoscaling', 'ec2', 'ssm']

_TEMPLATE_AMI = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"
_OVERRIDE_AMI = "/aws/service/ami-amazon-linux-latest/al2023-ami-minimal-kernel-default-x86_64"
_TYPE = "t3.nano"
_SPARE_TYPE = "t3.micro"
_EC2_GONE = ("InvalidVpcID.NotFound", "InvalidSubnetID.NotFound",
             "InvalidLaunchTemplateId.NotFound", "InvalidLaunchTemplateName.NotFoundException")
_SETTLED = {"Successful", "Failed", "Cancelled", "RollbackSuccessful", "RollbackFailed"}
_REFUSAL = ("The request isn't valid. All overrides in the mixed instances policy specified in the"
            " desired configuration must contain an image ID. Specify image IDs for each override"
            " and try again.")


@tags("axis:rejection", "cap:c4", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A ReplaceRootVolume instance refresh is refused while any override lacks an ImageId; once
    every override names one, the refresh swaps the running instance's root volume for that AMI
    and keeps the instance.
    """
    ec2 = ctx.client("ec2")
    asg = ctx.client("autoscaling")
    base_ami, override_ami = _public_amis(ctx)
    assert base_ami != override_ami, f"both public AMI parameters resolve to {base_ami!r}"

    subnet = _network(ctx, ec2, "10.171.0.0/16", "10.171.16.0/24")
    template_id, version = _template(ctx, ec2, base_ami)
    group = ctx.unique_name("sim2real-behav-rrv-")
    launched: list[str] = []
    spec = {"LaunchTemplateId": template_id, "Version": version}
    asg.create_auto_scaling_group(
        AutoScalingGroupName=group, MinSize=0, MaxSize=1, DesiredCapacity=1,
        VPCZoneIdentifier=subnet,
        MixedInstancesPolicy={
            "LaunchTemplate": {"LaunchTemplateSpecification": spec,
                               "Overrides": [{"InstanceType": _TYPE},
                                             {"InstanceType": _SPARE_TYPE}]},
            "InstancesDistribution": {"OnDemandAllocationStrategy": "prioritized",
                                      "OnDemandBaseCapacity": 0,
                                      "OnDemandPercentageAboveBaseCapacity": 100}},
        Tags=[{"Key": "sim2real", "Value": CHECK, "PropagateAtLaunch": True}])
    ctx.on_cleanup(lambda: _drop_group(ctx, asg, ec2, group, launched))

    instance_id = _first_in_service(ctx, asg, group, launched)
    before = _instance(ec2, instance_id)
    assert before["ImageId"] == base_ami, (
        f"the instance launched from {before['ImageId']!r}, not the template's AMI")
    old_root = _root_volume(before)
    ctx.on_cleanup(lambda: _drop_replaced_volume(ec2, old_root))

    def desired(*image_ids):
        overrides = [{"InstanceType": t} for t in (_TYPE, _SPARE_TYPE)]
        for override, image in zip(overrides, image_ids):
            override["ImageId"] = image
        return {"MixedInstancesPolicy": {"LaunchTemplate": {
            "LaunchTemplateSpecification": spec, "Overrides": overrides}}}

    code, message = _refusal(lambda: asg.start_instance_refresh(
        AutoScalingGroupName=group, Strategy="ReplaceRootVolume",
        DesiredConfiguration=desired(override_ami)))
    assert (code, message) == ("ValidationError", _REFUSAL), (
        f"a ReplaceRootVolume refresh with an override lacking ImageId gave {code!r}: {message!r}")
    refreshes = asg.describe_instance_refreshes(AutoScalingGroupName=group)["InstanceRefreshes"]
    assert refreshes == [], f"the refused refresh left refreshes {refreshes!r}"

    refresh_id = asg.start_instance_refresh(
        AutoScalingGroupName=group, Strategy="ReplaceRootVolume",
        DesiredConfiguration=desired(override_ami, override_ami))["InstanceRefreshId"]
    assert re.fullmatch(r"[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}", refresh_id), (
        f"StartInstanceRefresh returned InstanceRefreshId {refresh_id!r}")
    final = _settled_refresh(ctx, asg, group, refresh_id)
    assert final["Status"] == "Successful", (
        f"the ReplaceRootVolume refresh settled {final['Status']!r}: {final.get('StatusReason')!r}")

    after = _instance(ec2, instance_id)
    assert after["State"]["Name"] == "running", (
        f"the refreshed instance is {after['State']['Name']!r}, not running")
    assert after["ImageId"] == override_ami, (
        f"after root volume replacement the instance reports AMI {after['ImageId']!r}")
    new_root = _root_volume(after)
    assert new_root != old_root, "the instance kept its original root volume through the refresh"
    members = [i["InstanceId"] for i in asg.describe_auto_scaling_groups(
        AutoScalingGroupNames=[group])["AutoScalingGroups"][0]["Instances"]]
    assert members == [instance_id], (
        f"after the refresh the group holds {len(members)} instance(s), not its original one")


def _refusal(fn) -> tuple[str, str]:
    """The code and message ``fn`` is refused with; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _instance(ec2, instance_id: str) -> dict:
    return ec2.describe_instances(InstanceIds=[instance_id])["Reservations"][0]["Instances"][0]


def _root_volume(instance: dict) -> str:
    roots = [m["Ebs"]["VolumeId"] for m in instance["BlockDeviceMappings"]
             if m["DeviceName"] == instance["RootDeviceName"]]
    assert len(roots) == 1, f"instance root device mappings {instance['BlockDeviceMappings']!r}"
    assert re.fullmatch(r"vol-[0-9a-f]{8,17}", roots[0]), (
        f"the root device maps volume {roots[0]!r}")
    return roots[0]


def _drop_replaced_volume(ec2, volume_id: str) -> None:
    """Delete the replaced root volume if the refresh left it detached; one still attached goes
    with its instance, which the group's teardown terminates."""
    try:
        volume = ec2.describe_volumes(VolumeIds=[volume_id])["Volumes"][0]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "InvalidVolume.NotFound":
            return
        raise
    if volume["State"] == "available":
        ec2.delete_volume(VolumeId=volume_id)
        return
    attached = volume.get("Attachments", [])
    assert attached and all(a.get("DeleteOnTermination") for a in attached), (
        f"root volume {volume_id} is {volume['State']!r} and would outlive its instance")


def _settled_refresh(ctx, asg, group: str, refresh_id: str) -> dict:
    """The refresh once it reaches a terminal status."""
    stop = _deadline(ctx, 1200.0)
    while True:
        rows = asg.describe_instance_refreshes(
            AutoScalingGroupName=group, InstanceRefreshIds=[refresh_id])["InstanceRefreshes"]
        if rows and rows[0]["Status"] in _SETTLED:
            return rows[0]
        if time.monotonic() > stop:
            raise AssertionError(f"the refresh had not settled; last rows {rows!r}")
        time.sleep(2)


def _public_amis(ctx) -> tuple[str, str]:
    """The template's and the override's AMI, read from AWS public parameters."""
    found = ctx.client("ssm").get_parameters(Names=[_TEMPLATE_AMI, _OVERRIDE_AMI])
    values = {p["Name"]: p["Value"] for p in found["Parameters"]}
    assert set(values) == {_TEMPLATE_AMI, _OVERRIDE_AMI}, (
        f"public AMI parameters resolved {sorted(values)!r}, invalid {found['InvalidParameters']!r}")
    return values[_TEMPLATE_AMI], values[_OVERRIDE_AMI]


def _ignore_gone(fn, *codes: str) -> None:
    """Run one teardown call; only the resource's own not-found codes mean it is already gone."""
    try:
        fn()
    except ClientError as exc:
        if exc.response["Error"]["Code"] not in codes:
            raise


def _labels(ctx, kind: str) -> list[dict]:
    return [{"ResourceType": kind, "Tags": [
        {"Key": "sim2real", "Value": CHECK},
        {"Key": "Name", "Value": ctx.unique_name("sim2real-behav-rrv-")}]}]


def _network(ctx, ec2, vpc_cidr: str, subnet_cidr: str) -> str:
    """A VPC with one subnet in a zone that offers the instance type; returns the subnet id."""
    offers = ec2.describe_instance_type_offerings(
        LocationType="availability-zone",
        Filters=[{"Name": "instance-type", "Values": [_TYPE]}])["InstanceTypeOfferings"]
    zones = sorted(o["Location"] for o in offers)
    assert zones, f"no availability zone in {ctx.region} offers {_TYPE}"
    vpc = ec2.create_vpc(CidrBlock=vpc_cidr, TagSpecifications=_labels(ctx, "vpc"))["Vpc"]["VpcId"]
    ctx.on_cleanup(lambda: _ignore_gone(lambda: ec2.delete_vpc(VpcId=vpc), *_EC2_GONE))
    assert re.fullmatch(r"vpc-[0-9a-f]{8,17}", vpc), f"CreateVpc returned VpcId {vpc!r}"
    subnet = ec2.create_subnet(VpcId=vpc, CidrBlock=subnet_cidr, AvailabilityZone=zones[0],
                               TagSpecifications=_labels(ctx, "subnet"))["Subnet"]["SubnetId"]
    ctx.on_cleanup(lambda: _ignore_gone(lambda: ec2.delete_subnet(SubnetId=subnet), *_EC2_GONE))
    assert re.fullmatch(r"subnet-[0-9a-f]{8,17}", subnet), (
        f"CreateSubnet returned SubnetId {subnet!r}")
    return subnet


def _template(ctx, ec2, ami: str) -> tuple[str, str]:
    data = {"ImageId": ami, "InstanceType": _TYPE,
            "TagSpecifications": _labels(ctx, "instance") + _labels(ctx, "volume")}
    made = ec2.create_launch_template(
        LaunchTemplateName=ctx.unique_name("sim2real-behav-rrv-lt-"), LaunchTemplateData=data,
        TagSpecifications=_labels(ctx, "launch-template"))
    template_id = made["LaunchTemplate"]["LaunchTemplateId"]
    ctx.on_cleanup(lambda: _ignore_gone(
        lambda: ec2.delete_launch_template(LaunchTemplateId=template_id), *_EC2_GONE))
    assert re.fullmatch(r"lt-[0-9a-f]{17}", template_id), (
        f"CreateLaunchTemplate returned LaunchTemplateId {template_id!r}")
    return template_id, str(made["LaunchTemplate"]["LatestVersionNumber"])


def _deadline(ctx, wanted_s: float) -> float:
    left = ctx.time_left()
    cap = wanted_s if left is None else max(5.0, min(wanted_s, left - 120.0))
    return time.monotonic() + cap


def _first_in_service(ctx, asg, group: str, launched: list[str]) -> str:
    """The group's one instance once it is InService; every id seen is kept for teardown."""
    stop = _deadline(ctx, 600.0)
    seen = None
    while True:
        rows = asg.describe_auto_scaling_groups(
            AutoScalingGroupNames=[group])["AutoScalingGroups"][0]["Instances"]
        seen = rows
        for row in rows:
            if row["InstanceId"] not in launched:
                launched.append(row["InstanceId"])
        ready = [r["InstanceId"] for r in rows if r["LifecycleState"] == "InService"]
        if ready:
            assert re.fullmatch(r"i-[0-9a-f]{8,17}", ready[0]), (
                f"the group reports InService instance id {ready[0]!r}")
            return ready[0]
        if time.monotonic() > stop:
            raise AssertionError(f"no instance of the group reached InService; last rows {seen!r}")
        time.sleep(2)


def _drop_group(ctx, asg, ec2, group: str, launched: list[str]) -> None:
    """Force-delete the group, then wait until it is gone and every instance it launched is
    terminated, so the network and template are free to delete."""
    try:
        asg.delete_auto_scaling_group(AutoScalingGroupName=group, ForceDelete=True)
    except ClientError as exc:
        # Auto Scaling answers a missing group with a ValidationError; confirm it is absent.
        listed = asg.describe_auto_scaling_groups(AutoScalingGroupNames=[group])
        if exc.response["Error"]["Code"] != "ValidationError" or listed["AutoScalingGroups"]:
            raise
    stop = _deadline(ctx, 900.0)
    while asg.describe_auto_scaling_groups(AutoScalingGroupNames=[group])["AutoScalingGroups"]:
        if time.monotonic() > stop:
            raise AssertionError(f"group {group} still listed after its forced delete")
        time.sleep(2)
    if launched:
        ec2.get_waiter("instance_terminated").wait(
            InstanceIds=list(launched), WaiterConfig={"Delay": 2, "MaxAttempts": 300})


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
