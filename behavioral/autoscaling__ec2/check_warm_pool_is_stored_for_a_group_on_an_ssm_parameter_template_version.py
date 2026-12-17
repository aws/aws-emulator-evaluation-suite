"""warm-pool-is-stored-for-a-group-on-an-ssm-parameter-template-version."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "warm-pool-is-stored-for-a-group-on-an-ssm-parameter-template-version"
GROUP = "resource-binding"
SERVICES = ["autoscaling", "ec2"]

# A public parameter AWS publishes in every account; the template names it instead of an AMI id.
AMI_PARAMETER = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"
INSTANCE_TYPE = "t3.micro"
AMI_SHAPE = re.compile(r"^ami-[0-9a-f]{8,17}$")


def _ec2_teardown(undo, not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != not_found:
                raise
    return run_undo


def _zone_for(ec2) -> str:
    offered = {o["Location"] for o in ec2.describe_instance_type_offerings(
        LocationType="availability-zone",
        Filters=[{"Name": "instance-type", "Values": [INSTANCE_TYPE]}])["InstanceTypeOfferings"]}
    zones = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]}])["AvailabilityZones"]
        if z["ZoneName"] in offered)
    assert zones, f"no available zone offers {INSTANCE_TYPE!r}: offerings {sorted(offered)!r}"
    return zones[0]


def _network(ctx, ec2, name: str) -> str:
    """A VPC and one subnet of the check's own; returns the subnet id."""
    tag = [{"Key": "Name", "Value": name}, {"Key": "sim2real", "Value": CHECK}]
    vpc = ec2.create_vpc(CidrBlock="10.71.0.0/16", TagSpecifications=[
        {"ResourceType": "vpc", "Tags": tag}])["Vpc"]["VpcId"]
    ctx.on_cleanup(_ec2_teardown(lambda: ec2.delete_vpc(VpcId=vpc), "InvalidVpcID.NotFound"))
    subnet = ec2.create_subnet(VpcId=vpc, CidrBlock="10.71.1.0/24", AvailabilityZone=_zone_for(ec2),
                               TagSpecifications=[{"ResourceType": "subnet", "Tags": tag}])
    subnet_id = subnet["Subnet"]["SubnetId"]
    ctx.on_cleanup(_ec2_teardown(lambda: ec2.delete_subnet(SubnetId=subnet_id),
                                 "InvalidSubnetID.NotFound"))
    return subnet_id


def _group(asg, name: str) -> list:
    return asg.describe_auto_scaling_groups(AutoScalingGroupNames=[name])["AutoScalingGroups"]


def _remove_group(asg, name: str) -> None:
    """Force-delete the group and wait until it no longer describes."""
    if _group(asg, name):
        asg.delete_auto_scaling_group(AutoScalingGroupName=name, ForceDelete=True)
    deadline = time.monotonic() + 600
    while True:
        if not _group(asg, name):
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"group {name} still describes 600 s after its delete")
        time.sleep(2)


def _warm_pool(asg, name: str):
    return asg.describe_warm_pool(AutoScalingGroupName=name).get("WarmPoolConfiguration")


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A warm pool is stored for a group on a template version that names its AMI as a Systems
    Manager parameter, and survives the group moving between that version and an AMI-id version.

    Reference: https://docs.aws.amazon.com/autoscaling/ec2/userguide/using-systems-manager-parameters.html
    """
    ec2 = ctx.client("ec2")
    asg = ctx.client("autoscaling")
    name = ctx.unique_name("sim2real-xsvc-wpssm-")
    subnet_id = _network(ctx, ec2, name)

    template_id = ec2.create_launch_template(
        LaunchTemplateName=name,
        LaunchTemplateData={"ImageId": f"resolve:ssm:{AMI_PARAMETER}", "InstanceType": INSTANCE_TYPE},
        TagSpecifications=[{"ResourceType": "launch-template",
                            "Tags": [{"Key": "sim2real", "Value": CHECK}]}],
    )["LaunchTemplate"]["LaunchTemplateId"]
    ctx.on_cleanup(_ec2_teardown(lambda: ec2.delete_launch_template(LaunchTemplateId=template_id),
                                 "InvalidLaunchTemplateId.NotFound"))

    stored = ec2.describe_launch_template_versions(
        LaunchTemplateId=template_id, Versions=["1"])["LaunchTemplateVersions"][0]
    assert stored["LaunchTemplateData"]["ImageId"] == f"resolve:ssm:{AMI_PARAMETER}", (
        f"version 1 must keep the parameter reference, stored {stored['LaunchTemplateData']!r}")
    resolved = ec2.describe_launch_template_versions(
        LaunchTemplateId=template_id, Versions=["1"], ResolveAlias=True)["LaunchTemplateVersions"][0]
    ami_id = resolved["LaunchTemplateData"]["ImageId"]
    assert AMI_SHAPE.match(ami_id), f"ResolveAlias must return an AMI id, got {ami_id!r}"

    asg.create_auto_scaling_group(
        AutoScalingGroupName=name, MinSize=0, MaxSize=0, DesiredCapacity=0,
        LaunchTemplate={"LaunchTemplateId": template_id, "Version": "1"},
        VPCZoneIdentifier=subnet_id,
        Tags=[{"Key": "sim2real", "Value": CHECK, "PropagateAtLaunch": True}],
    )
    ctx.on_cleanup(lambda: _remove_group(asg, name))

    asg.put_warm_pool(AutoScalingGroupName=name, MinSize=0)
    config = _warm_pool(asg, name)
    assert config is not None, "PutWarmPool on the parameter-backed group left no warm pool"
    assert (config.get("MinSize"), config.get("PoolState")) == (0, "Stopped"), (
        f"the warm pool must hold MinSize 0 in the default Stopped state, got {config!r}")

    second = ec2.create_launch_template_version(
        LaunchTemplateId=template_id, SourceVersion="1",
        LaunchTemplateData={"ImageId": ami_id})["LaunchTemplateVersion"]
    assert second["VersionNumber"] == 2, f"the new version is numbered {second['VersionNumber']!r}"
    for version in ("2", "1"):
        asg.update_auto_scaling_group(
            AutoScalingGroupName=name,
            LaunchTemplate={"LaunchTemplateId": template_id, "Version": version})
        bound = _group(asg, name)[0]["LaunchTemplate"]
        assert (bound["LaunchTemplateId"], bound["Version"]) == (template_id, version), (
            f"the group must use version {version} of its template, it holds {bound!r}")
        kept = _warm_pool(asg, name)
        assert kept is not None and kept.get("MinSize") == 0, (
            f"the warm pool must survive the move to version {version}, it reads {kept!r}")

    asg.delete_warm_pool(AutoScalingGroupName=name, ForceDelete=True)
    deadline = time.monotonic() + 300
    while True:
        remaining = _warm_pool(asg, name)
        if remaining is None:
            break
        assert time.monotonic() < deadline, f"the deleted warm pool still reads {remaining!r}"
        time.sleep(2)
    group = _group(asg, name)
    assert group and group[0]["LaunchTemplate"]["Version"] == "1", (
        f"deleting the warm pool must leave the group on version 1, it reads {group!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
