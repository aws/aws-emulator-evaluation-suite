"""m6in-2xlarge-launch-template-above-eight-ena-queues-rejected."""
from __future__ import annotations

import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "m6in-2xlarge-launch-template-above-eight-ena-queues-rejected"
GROUP = "ena-queues"
SERVICES = ["ec2"]

_TYPE = "m6in.2xlarge"
# Documented maximum ENA queues per interface for m6in.2xlarge.
_PER_INTERFACE_MAX = 8
_AMI_PARAM = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; a success fails the check."""
    try:
        got = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {got!r}")


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _tags(label: str) -> list[dict]:
    return [{"Key": "sim2real", "Value": label}]


def _template_data(image: str, subnet_id: str, queues: int, label: str) -> dict:
    return {
        "ImageId": image,
        "InstanceType": _TYPE,
        "NetworkInterfaces": [{"DeviceIndex": 0, "SubnetId": subnet_id, "EnaQueueCount": queues}],
        "TagSpecifications": [{"ResourceType": "instance", "Tags": _tags(label)},
                              {"ResourceType": "volume", "Tags": _tags(label)}],
    }


def _shaped(value: str, prefix: str) -> None:
    """Fail unless ``value`` has the documented ``<prefix>-<hex>`` id form."""
    assert re.fullmatch(rf"{prefix}-[0-9a-f]{{8,17}}", value or ""), (
        f"a {prefix} id read back as {len(value or '')} chars not of the {prefix}-<hex> form"
    )


@tags("axis:rejection", "cap:c1", "cap:c5", "concern:negative-classes",
      "concern:representation", "plane:control")
def run(ctx) -> None:
    """A launch template refuses 9 ENA queues (not a power of 2) but stores 16 for an m6in.2xlarge
    interface; launching that version is refused at the maximum of 8, and the version with 8 launches.

    Reference: https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/ena-queues.html
    """
    ec2 = ctx.client("ec2")
    ssm = ctx.client("ssm")
    label = ctx.unique_name("sim2real-enalt-")

    image = ssm.get_parameter(Name=_AMI_PARAM)["Parameter"]["Value"]
    offered = {o["Location"] for o in ec2.describe_instance_type_offerings(
        LocationType="availability-zone",
        Filters=[{"Name": "instance-type", "Values": [_TYPE]}])["InstanceTypeOfferings"]}
    zones = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]}])["AvailabilityZones"]
        if z["ZoneName"] in offered)
    assert zones, f"no available zone offers {_TYPE}; offerings were {sorted(offered)!r}"

    vpc_id = ec2.create_vpc(CidrBlock="10.62.0.0/16", TagSpecifications=[
        {"ResourceType": "vpc", "Tags": _tags(label)}])["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_vpc(VpcId=vpc_id), "InvalidVpcID.NotFound"))
    _shaped(vpc_id, "vpc")
    subnet_id = ec2.create_subnet(VpcId=vpc_id, CidrBlock="10.62.4.0/24",
                                  AvailabilityZone=zones[0], TagSpecifications=[
        {"ResourceType": "subnet", "Tags": _tags(label)}])["Subnet"]["SubnetId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_subnet(SubnetId=subnet_id),
                             "InvalidSubnetID.NotFound"))
    _shaped(subnet_id, "subnet")

    created = ec2.create_launch_template(
        LaunchTemplateName=label,
        LaunchTemplateData=_template_data(image, subnet_id, _PER_INTERFACE_MAX, label),
        TagSpecifications=[{"ResourceType": "launch-template", "Tags": _tags(label)}],
    )["LaunchTemplate"]
    template_id = created["LaunchTemplateId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_launch_template(LaunchTemplateId=template_id),
                             "InvalidLaunchTemplateId.NotFound"))
    _shaped(template_id, "lt")
    first = (created["LatestVersionNumber"], created["DefaultVersionNumber"])
    assert first == (1, 1), f"a new template's (latest, default) versions were {first!r}, expected (1, 1)"

    odd = _PER_INTERFACE_MAX + 1
    got = _refusal(lambda: ec2.create_launch_template_version(
        LaunchTemplateId=template_id,
        LaunchTemplateData=_template_data(image, subnet_id, odd, label)))
    want = ("InvalidParameterValue", "The ENA queue count specified must be a power of 2")
    assert got == want, f"a version with {odd} queues answered {got!r}, expected {want!r}"

    # Queue counts are powers of 2, so the next count above the maximum is twice it.
    over = _PER_INTERFACE_MAX * 2
    version = ec2.create_launch_template_version(
        LaunchTemplateId=template_id,
        LaunchTemplateData=_template_data(image, subnet_id, over, label),
    )["LaunchTemplateVersion"]["VersionNumber"]
    assert version == 2, (
        f"the version after a refused one was numbered {version!r}, expected 2"
    )

    stored = {
        v["VersionNumber"]: [n.get("EnaQueueCount")
                             for n in v["LaunchTemplateData"]["NetworkInterfaces"]]
        for v in ec2.describe_launch_template_versions(
            LaunchTemplateId=template_id, Versions=["1", "2"])["LaunchTemplateVersions"]
    }
    assert stored == {1: [_PER_INTERFACE_MAX], 2: [over]}, (
        f"template versions hold queue counts {stored!r}, expected "
        f"{ {1: [_PER_INTERFACE_MAX], 2: [over]}!r}"
    )

    def _launch(v: str):
        return ec2.run_instances(DryRun=True, MinCount=1, MaxCount=1,
                                 LaunchTemplate={"LaunchTemplateId": template_id, "Version": v})

    got = _refusal(lambda: _launch("2"))
    want = ("InvalidParameterValue",
            "The ENA queue count for an interface on network card 0 exceeds the maximum "
            f"allowed value of {_PER_INTERFACE_MAX}")
    assert got == want, f"launching version 2 ({over} queues) answered {got!r}, expected {want!r}"

    got = _refusal(lambda: _launch("1"))
    want = ("DryRunOperation", "Request would have succeeded, but DryRun flag is set.")
    assert got == want, (
        f"launching version 1 ({_PER_INTERFACE_MAX} queues) answered {got!r}, expected {want!r}"
    )

    launched = [i["InstanceId"]
                for page in ec2.get_paginator("describe_instances").paginate(
                    Filters=[{"Name": "tag:sim2real", "Values": [label]}])
                for r in page["Reservations"] for i in r["Instances"]]
    assert launched == [], f"{len(launched)} instance(s) carry this run's tag after dry runs only"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
