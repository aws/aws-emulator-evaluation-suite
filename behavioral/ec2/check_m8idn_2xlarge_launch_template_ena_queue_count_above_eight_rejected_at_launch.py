"""m8idn-2xlarge-launch-template-ena-queue-count-above-eight-rejected-at-launch."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "m8idn-2xlarge-launch-template-ena-queue-count-above-eight-rejected-at-launch"
GROUP = "ena-queues"
SERVICES = ["ec2"]

_ITYPE = "m8idn.2xlarge"
# Documented maximum ENA queues per interface for m8idn.2xlarge.
_PER_IFACE_MAX = 8
_NOT_POWER = ("InvalidParameterValue", "The ENA queue count specified must be a power of 2")
_DRY_OK = ("DryRunOperation", "Request would have succeeded, but DryRun flag is set.")
_ABOVE = ("InvalidParameterValue",
          f"The ENA queue count for an interface on network card 0 exceeds the maximum allowed value of {_PER_IFACE_MAX}")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _answer(fn) -> tuple[str, str]:
    """(code, message) of the error a DryRun call raises; a DryRun that returns fails."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"a DryRun call returned a result instead of an error: {result!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A launch template refuses an ENA queue count of 9 as not a power of 2 but stores 16, and
    launching m8idn.2xlarge from that version is refused against its maximum of 8, which passes
    launch validation (DryRun).

    Reference: https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/ena-queues.html
    """
    ec2 = ctx.client("ec2")
    name = ctx.unique_name("sim2real-enalt-")
    marks = [{"Key": "sim2real", "Value": name}]

    offered = {o["Location"] for o in ec2.describe_instance_type_offerings(
        LocationType="availability-zone",
        Filters=[{"Name": "instance-type", "Values": [_ITYPE]}])["InstanceTypeOfferings"]}
    zones = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]}])["AvailabilityZones"] if z["ZoneName"] in offered)
    assert zones, f"no available zone offers {_ITYPE}; offerings were {sorted(offered)!r}"

    vpc_id = ec2.create_vpc(CidrBlock="10.88.0.0/16",
                            TagSpecifications=[{"ResourceType": "vpc", "Tags": marks}])["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_vpc(VpcId=vpc_id), "InvalidVpcID.NotFound"))
    assert vpc_id.startswith("vpc-"), f"vpc id has shape {vpc_id[:4]!r}, expected vpc-"
    subnet_id = ec2.create_subnet(VpcId=vpc_id, CidrBlock="10.88.2.0/24", AvailabilityZone=zones[0],
                                  TagSpecifications=[{"ResourceType": "subnet", "Tags": marks}])["Subnet"]["SubnetId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_subnet(SubnetId=subnet_id), "InvalidSubnetID.NotFound"))
    assert subnet_id.startswith("subnet-"), f"subnet id has shape {subnet_id[:7]!r}, expected subnet-"

    images = ec2.describe_images(Owners=["amazon"], Filters=[
        {"Name": "name", "Values": ["al2023-ami-2023.*-kernel-6.1-x86_64"]},
        {"Name": "state", "Values": ["available"]}])["Images"]
    assert images, "no Amazon-owned AL2023 x86_64 image is available in this region"
    ami = max(images, key=lambda i: i["CreationDate"])["ImageId"]

    def data(count: int) -> dict:
        return {"ImageId": ami, "InstanceType": _ITYPE,
                "NetworkInterfaces": [{"DeviceIndex": 0, "SubnetId": subnet_id, "EnaQueueCount": count}]}

    def create(count: int) -> dict:
        return ec2.create_launch_template(
            LaunchTemplateName=name, LaunchTemplateData=data(count),
            TagSpecifications=[{"ResourceType": "launch-template", "Tags": marks}])

    try:
        accepted = create(_PER_IFACE_MAX + 1)
    except ClientError as exc:
        odd = (exc.response["Error"]["Code"], exc.response["Error"]["Message"])
    else:
        stray = accepted["LaunchTemplate"]["LaunchTemplateId"]
        ctx.on_cleanup(_teardown(lambda: ec2.delete_launch_template(LaunchTemplateId=stray),
                                 "InvalidLaunchTemplateId.NotFound"))
        raise AssertionError(f"a template storing {_PER_IFACE_MAX + 1} ENA queues was created: {stray[:3]}...")
    assert odd == _NOT_POWER, f"a template storing {_PER_IFACE_MAX + 1} ENA queues gave {odd!r}"
    listed = ec2.describe_launch_templates(
        Filters=[{"Name": "launch-template-name", "Values": [name]}])["LaunchTemplates"]
    assert listed == [], f"the refused create left {len(listed)} template(s) named as requested"

    template = create(_PER_IFACE_MAX * 2)["LaunchTemplate"]
    lt_id = template["LaunchTemplateId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_launch_template(LaunchTemplateId=lt_id),
                             "InvalidLaunchTemplateId.NotFound"))
    assert lt_id.startswith("lt-"), f"launch template id has shape {lt_id[:3]!r}, expected lt-"
    v2 = ec2.create_launch_template_version(
        LaunchTemplateId=lt_id, LaunchTemplateData=data(_PER_IFACE_MAX))["LaunchTemplateVersion"]
    assert v2["VersionNumber"] == 2, f"second version numbered {v2['VersionNumber']!r}"

    stored = {v["VersionNumber"]: v["LaunchTemplateData"]["NetworkInterfaces"][0].get("EnaQueueCount")
              for v in ec2.describe_launch_template_versions(LaunchTemplateId=lt_id)["LaunchTemplateVersions"]}
    assert stored == {1: _PER_IFACE_MAX * 2, 2: _PER_IFACE_MAX}, f"stored ENA queue counts are {stored!r}"

    def dry_launch(version: str):
        return ec2.run_instances(
            MinCount=1, MaxCount=1, DryRun=True,
            LaunchTemplate={"LaunchTemplateId": lt_id, "Version": version})

    over = _answer(lambda: dry_launch("1"))
    assert over == _ABOVE, f"launching the version storing 16 ENA queues gave {over!r}"
    at_limit = _answer(lambda: dry_launch("2"))
    assert at_limit == _DRY_OK, f"launching the version storing 8 ENA queues gave {at_limit!r}"

    ec2.delete_launch_template(LaunchTemplateId=lt_id)
    missing = ("InvalidLaunchTemplateId.NotFound",
               f"The specified launch template, with template ID {lt_id}, does not exist.")
    gone = _answer(lambda: ec2.describe_launch_template_versions(LaunchTemplateId=lt_id))
    assert gone == missing, f"reading the deleted template gave {gone!r}"
    after_delete = _answer(lambda: dry_launch("2"))
    assert after_delete == missing, (
        f"launching from the deleted template gave {after_delete!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
