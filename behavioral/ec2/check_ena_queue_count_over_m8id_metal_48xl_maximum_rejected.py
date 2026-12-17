"""ena-queue-count-over-m8id-metal-48xl-maximum-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "ena-queue-count-over-m8id-metal-48xl-maximum-rejected"
GROUP = "ena-queues"
SERVICES = ["ec2"]

# large-instance: only dry-run launches name this type, so no instance of it ever starts
_TYPE = "m8id.metal-48xl"
_PER_INTERFACE_MAX = 128
_AMI_PARAM = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"


def _gone_or_retry(undo, gone):
    """Run a delete; a not-found code means done, a dependency backs off for at most 10 tries."""
    delay = 2.0
    for attempt in range(10):
        try:
            undo()
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code in gone:
                return
            if code != "DependencyViolation" or attempt == 9:
                raise
        time.sleep(delay)
        delay = min(delay * 2, 20.0)


def _stop_launched(ec2, instance_ids):
    """Terminate instances a dry run should never have started, and wait until they are gone."""
    ec2.terminate_instances(InstanceIds=instance_ids)
    ec2.get_waiter("instance_terminated").wait(
        InstanceIds=instance_ids, WaiterConfig={"Delay": 2, "MaxAttempts": 150}
    )


@tags("axis:rejection", "cap:c4", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A launch template stores 256 ENA queues on an m8id.metal-48xl interface without checking
    it; launching from that version is refused at the type's maximum of 128, a 128 version passes.

    Reference: https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/ena-queues.html
    """
    ec2 = ctx.client("ec2")
    marker = ctx.unique_name("sim2real-enaqm48-")
    tag = [{"Key": "sim2real", "Value": marker}]
    over = _PER_INTERFACE_MAX * 2
    offered = {o["Location"] for o in ec2.describe_instance_type_offerings(
        LocationType="availability-zone",
        Filters=[{"Name": "instance-type", "Values": [_TYPE]}],
    )["InstanceTypeOfferings"]}
    zones = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]}])["AvailabilityZones"]
        if z["ZoneName"] in offered)
    assert zones, f"no available zone offers {_TYPE}; offered in {sorted(offered)!r}"
    ami = ctx.client("ssm").get_parameter(Name=_AMI_PARAM)["Parameter"]["Value"]
    assert re.fullmatch(r"ami-[0-9a-f]{8,17}", ami), f"the AMI parameter holds {ami!r}"

    vpc_id = ec2.create_vpc(
        CidrBlock="10.63.0.0/16", TagSpecifications=[{"ResourceType": "vpc", "Tags": tag}],
    )["Vpc"]["VpcId"]
    ctx.on_cleanup(lambda: _gone_or_retry(lambda: ec2.delete_vpc(VpcId=vpc_id),
                                          ("InvalidVpcID.NotFound",)))
    assert re.fullmatch(r"vpc-[0-9a-f]{8,17}", vpc_id), f"CreateVpc returned id {vpc_id!r}"
    subnet_id = ec2.create_subnet(
        VpcId=vpc_id, CidrBlock="10.63.8.0/24", AvailabilityZone=zones[0],
        TagSpecifications=[{"ResourceType": "subnet", "Tags": tag}],
    )["Subnet"]["SubnetId"]
    ctx.on_cleanup(lambda: _gone_or_retry(lambda: ec2.delete_subnet(SubnetId=subnet_id),
                                          ("InvalidSubnetID.NotFound",)))
    assert re.fullmatch(r"subnet-[0-9a-f]{8,17}", subnet_id), (
        f"CreateSubnet returned id {subnet_id!r}"
    )

    def _data(queues):
        return {"ImageId": ami, "InstanceType": _TYPE,
                "NetworkInterfaces": [{"DeviceIndex": 0, "SubnetId": subnet_id,
                                       "DeleteOnTermination": True, "EnaQueueCount": queues}]}

    template = ec2.create_launch_template(
        LaunchTemplateName=marker, LaunchTemplateData=_data(over),
        TagSpecifications=[{"ResourceType": "launch-template", "Tags": tag}],
    )["LaunchTemplate"]
    template_id = template["LaunchTemplateId"]
    ctx.on_cleanup(lambda: _gone_or_retry(
        lambda: ec2.delete_launch_template(LaunchTemplateId=template_id),
        ("InvalidLaunchTemplateId.NotFound",)))
    assert re.fullmatch(r"lt-[0-9a-f]{17}", template_id), (
        f"CreateLaunchTemplate returned id {template_id!r}"
    )
    second = ec2.create_launch_template_version(
        LaunchTemplateId=template_id, LaunchTemplateData=_data(_PER_INTERFACE_MAX),
    )["LaunchTemplateVersion"]
    assert second["VersionNumber"] == 2, (
        f"the second version is numbered {second['VersionNumber']!r}"
    )

    stored = {v["VersionNumber"]: v["LaunchTemplateData"]["NetworkInterfaces"][0]["EnaQueueCount"]
              for v in ec2.describe_launch_template_versions(
                  LaunchTemplateId=template_id)["LaunchTemplateVersions"]}
    assert stored == {1: over, 2: _PER_INTERFACE_MAX}, (
        f"the template versions store ENA queue counts {stored!r}"
    )

    def _dry_launch(version):
        try:
            result = ec2.run_instances(
                DryRun=True, MinCount=1, MaxCount=1,
                LaunchTemplate={"LaunchTemplateId": template_id, "Version": version},
                TagSpecifications=[{"ResourceType": "instance", "Tags": tag}],
            )
        except ClientError as exc:
            return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
        started = [i["InstanceId"] for i in result.get("Instances", [])]
        if started:
            ctx.on_cleanup(lambda: _stop_launched(ec2, started))
        raise AssertionError(
            f"a dry run from version {version} launched {len(started)} instance(s)"
        )

    refused = _dry_launch("1")
    assert refused == (
        "InvalidParameterValue",
        "The ENA queue count for an interface on network card 0 exceeds the maximum allowed "
        f"value of {_PER_INTERFACE_MAX}",
    ), f"launching from the {over}-queue version gave {refused!r}"
    at_limit = _dry_launch("2")
    assert at_limit[0] == "DryRunOperation", (
        f"launching from the {_PER_INTERFACE_MAX}-queue version gave {at_limit!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
