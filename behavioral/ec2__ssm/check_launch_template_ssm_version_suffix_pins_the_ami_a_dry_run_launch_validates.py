"""launch-template-ssm-version-suffix-pins-the-ami-a-dry-run-launch-validates."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "launch-template-ssm-version-suffix-pins-the-ami-a-dry-run-launch-validates"
GROUP = "ssm-image-reference"
SERVICES = ["ec2", "ssm"]

_X86 = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"
_ARM = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-arm64"
_TYPE = "t3.micro"


def _undo(fn, *not_found):
    """Cleanup that treats only the resource's own not-found codes as already deleted."""
    def run_it():
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in not_found:
                raise
    return run_it


def _wait_for(read, ok, what, budget_s=90.0):
    """Read until ok(value) holds; raise naming the last value when the budget runs out."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if ok(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} did not hold within {budget_s}s; last read {value!r}")
        time.sleep(2)


def _version_of(ssm, name):
    try:
        return ssm.get_parameter(Name=name)["Parameter"]["Version"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ParameterNotFound":
            return None
        raise


def _dry_run(ec2, template, subnet):
    """The (code, message) a DryRun launch from the template's latest version answers."""
    try:
        ec2.run_instances(LaunchTemplate={"LaunchTemplateName": template, "Version": "$Latest"},
                          SubnetId=subnet, MinCount=1, MaxCount=1, DryRun=True)
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError("a DryRun launch returned without an error; DryRun always answers one")


def _tagspec(rtype):
    return [{"ResourceType": rtype, "Tags": [{"Key": "sim2real", "Value": CHECK}]}]


def _own_subnet(ctx, ec2):
    """A subnet in a VPC this check creates, in a zone that offers the instance type."""
    vpc = ec2.create_vpc(CidrBlock="10.61.0.0/16", TagSpecifications=_tagspec("vpc"))["Vpc"]["VpcId"]
    ctx.on_cleanup(_undo(lambda: ec2.delete_vpc(VpcId=vpc), "InvalidVpcID.NotFound"))
    offered = {o["Location"] for o in ec2.describe_instance_type_offerings(
        LocationType="availability-zone",
        Filters=[{"Name": "instance-type", "Values": [_TYPE]}])["InstanceTypeOfferings"]}
    zones = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]}])["AvailabilityZones"]
        if z["ZoneName"] in offered)
    assert zones, f"no available zone offers {_TYPE}; offered in {sorted(offered)!r}"
    subnet = ec2.create_subnet(VpcId=vpc, CidrBlock="10.61.1.0/24", AvailabilityZone=zones[0],
                               TagSpecifications=_tagspec("subnet"))["Subnet"]["SubnetId"]
    ctx.on_cleanup(_undo(lambda: ec2.delete_subnet(SubnetId=subnet), "InvalidSubnetID.NotFound"))
    return subnet


def _template(ctx, ec2, image_ref):
    name = ctx.unique_name("sim2real-xsvc-ltpin-")
    ec2.create_launch_template(LaunchTemplateName=name, TagSpecifications=_tagspec("launch-template"),
                               LaunchTemplateData={"ImageId": image_ref, "InstanceType": _TYPE})
    ctx.on_cleanup(_undo(lambda: ec2.delete_launch_template(LaunchTemplateName=name),
                         "InvalidLaunchTemplateName.NotFoundException"))
    return name


def _resolved(ec2, template):
    return ec2.describe_launch_template_versions(
        LaunchTemplateName=template, Versions=["$Latest"], ResolveAlias=True,
    )["LaunchTemplateVersions"][0]["LaunchTemplateData"]["ImageId"]


@tags("axis:happy-path", "cap:c1", "concern:representation", "concern:negative-classes",
      "plane:control")
def run(ctx) -> None:
    """A resolve:ssm ImageId ending in :1 resolves to version 1's AMI after the parameter moves on,
    while the bare name follows the latest; a DryRun launch validates the AMI each one resolves to.

    Reference: https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/create-launch-template.html
    """
    ec2 = ctx.client("ec2")
    ssm = ctx.client("ssm")
    x86_ami = ssm.get_parameter(Name=_X86)["Parameter"]["Value"]
    arm_ami = ssm.get_parameter(Name=_ARM)["Parameter"]["Value"]
    assert x86_ami.startswith("ami-") and arm_ami.startswith("ami-") and x86_ami != arm_ami, (
        f"the public x86_64 and arm64 parameters hold {x86_ami!r} and {arm_ami!r}")

    param = ctx.unique_name("sim2real-xsvc-golden-ami-")
    put = ssm.put_parameter(Name=param, Value=x86_ami, Type="String", DataType="aws:ec2:image",
                            Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_undo(lambda: ssm.delete_parameter(Name=param), "ParameterNotFound"))
    assert put["Version"] == 1, f"the first write answered version {put['Version']!r}"
    _wait_for(lambda: _version_of(ssm, param), lambda v: v == 1, "version 1 becoming readable")
    put = ssm.put_parameter(Name=param, Value=arm_ami, Type="String", DataType="aws:ec2:image",
                            Overwrite=True)
    assert put["Version"] == 2, f"the overwrite answered version {put['Version']!r}"
    _wait_for(lambda: _version_of(ssm, param), lambda v: v == 2, "version 2 becoming the latest")

    subnet = _own_subnet(ctx, ec2)
    pinned = _template(ctx, ec2, f"resolve:ssm:{param}:1")
    floating = _template(ctx, ec2, f"resolve:ssm:{param}")

    stored = ec2.describe_launch_template_versions(
        LaunchTemplateName=pinned, Versions=["$Latest"])["LaunchTemplateVersions"][0]
    assert stored["LaunchTemplateData"]["ImageId"] == f"resolve:ssm:{param}:1", (
        f"the pinned template stores ImageId {stored['LaunchTemplateData']['ImageId']!r}")

    got = _resolved(ec2, pinned)
    assert got == x86_ami, f"the :1 reference resolved to {got!r}, expected version 1's {x86_ami!r}"
    got = _wait_for(lambda: _resolved(ec2, floating), lambda v: v == arm_ami,
                    "the bare reference resolving to version 2")
    assert got == arm_ami, f"the bare reference resolved to {got!r}, expected {arm_ami!r}"

    want_ok = ("DryRunOperation", "Request would have succeeded, but DryRun flag is set.")
    got = _dry_run(ec2, pinned, subnet)
    assert got == want_ok, f"a DryRun launch from the :1 template answered {got!r}"

    want_arch = ("InvalidParameterValue",
                 "The architecture 'x86_64' of the specified instance type does not match the "
                 "architecture 'arm64' of the specified AMI. Specify an instance type and an AMI "
                 "that have matching architectures, and try again. You can use "
                 "'describe-instance-types' or 'describe-images' to discover the architecture of "
                 "the instance type or AMI.")
    got = _dry_run(ec2, floating, subnet)
    assert got == want_arch, (
        f"a DryRun {_TYPE} launch from the bare reference (now an arm64 AMI) answered {got!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
