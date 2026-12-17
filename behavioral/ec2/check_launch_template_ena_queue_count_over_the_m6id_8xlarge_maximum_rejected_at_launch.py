"""launch-template-ena-queue-count-over-the-m6id-8xlarge-maximum-rejected-at-launch."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "launch-template-ena-queue-count-over-the-m6id-8xlarge-maximum-rejected-at-launch"
GROUP = "ena-queues"
SERVICES = ["ec2"]

# large-instance: the per-interface ENA queue maximum asserted exists only on this size; every
# launch is a dry run, so no instance of it starts.
_TYPE = "m6id.8xlarge"
_PER_INTERFACE_MAX = 32
_X86_AMI = "resolve:ssm:/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"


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


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` raises; an unexpected success raises with what came back."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected the request to be refused, but it succeeded: {result!r}")


def _offering_zone(ec2, zones) -> str:
    offered = {
        o["Location"]
        for o in ec2.describe_instance_type_offerings(
            LocationType="availability-zone",
            Filters=[{"Name": "instance-type", "Values": [_TYPE]}],
        )["InstanceTypeOfferings"]
    }
    up = {
        z["ZoneName"]
        for z in ec2.describe_availability_zones(
            Filters=[{"Name": "state", "Values": ["available"]}]
        )["AvailabilityZones"]
    }
    usable = [z for z in zones if z in offered and z in up]
    assert usable, f"no available zone of the network offers {_TYPE}; offered {sorted(offered)!r}"
    return usable[0]


def _data(subnet: str, count: int) -> dict:
    return {
        "ImageId": _X86_AMI,
        "InstanceType": _TYPE,
        "NetworkInterfaces": [{"DeviceIndex": 0, "SubnetId": subnet,
                               "AssociatePublicIpAddress": False, "EnaQueueCount": count}],
    }


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """A launch template refuses 33 ENA queues as no power of 2 but stores 64, above m6id.8xlarge's
    per-interface maximum of 32; launching from it is refused for the maximum, from 32 it passes.

    Reference: https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/ena-queues.html
    """
    ec2 = ctx.client("ec2")
    net = ctx.network()
    subnet = net.subnets[_offering_zone(ec2, net.availability_zones)]
    name = ctx.unique_name("sim2real-enaq-lt-")
    over = _PER_INTERFACE_MAX * 2

    lt = ec2.create_launch_template(
        LaunchTemplateName=name, LaunchTemplateData=_data(subnet, _PER_INTERFACE_MAX),
        TagSpecifications=[{"ResourceType": "launch-template",
                            "Tags": [{"Key": "sim2real", "Value": name}]}],
    )["LaunchTemplate"]["LaunchTemplateId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_launch_template(LaunchTemplateId=lt),
                             "InvalidLaunchTemplateId.NotFound"))
    # A template refuses a count that is not a power of 2 itself, so one over the maximum is
    # refused here and the next power of 2 is what it stores.
    odd = _PER_INTERFACE_MAX + 1
    got = _refusal(lambda: ec2.create_launch_template_version(
        LaunchTemplateId=lt, LaunchTemplateData=_data(subnet, odd)))
    pow2 = ("InvalidParameterValue", "The ENA queue count specified must be a power of 2")
    assert got == pow2, f"a version at {odd} queues gave {got!r}, expected {pow2!r}"

    v2 = ec2.create_launch_template_version(
        LaunchTemplateId=lt, LaunchTemplateData=_data(subnet, over)
    )["LaunchTemplateVersion"]["VersionNumber"]
    assert v2 == 2, f"the second version was numbered {v2!r}, expected 2"

    stored = {
        v["VersionNumber"]: v["LaunchTemplateData"]["NetworkInterfaces"][0].get("EnaQueueCount")
        for v in ec2.describe_launch_template_versions(LaunchTemplateId=lt)[
            "LaunchTemplateVersions"]
    }
    assert stored == {1: _PER_INTERFACE_MAX, 2: over}, (
        f"the versions store ENA queue counts {stored!r}, expected {{1: {_PER_INTERFACE_MAX}, "
        f"2: {over}}}"
    )

    def launch(version: str):
        return ec2.run_instances(
            LaunchTemplate={"LaunchTemplateId": lt, "Version": version},
            MinCount=1, MaxCount=1, DryRun=True,
        )

    control = _refusal(lambda: launch("1"))
    dry = ("DryRunOperation", "Request would have succeeded, but DryRun flag is set.")
    assert control == dry, (
        f"a dry run from the version at {_PER_INTERFACE_MAX} queues gave {control!r}, "
        f"expected {dry!r}"
    )

    expected = (
        "InvalidParameterValue",
        "The ENA queue count for an interface on network card 0 exceeds the maximum allowed "
        f"value of {_PER_INTERFACE_MAX}",
    )
    got = _refusal(lambda: launch("2"))
    assert got == expected, (
        f"a dry run from the version at {over} queues gave {got!r}, expected {expected!r}"
    )

    direct = _refusal(lambda: ec2.run_instances(
        MinCount=1, MaxCount=1, DryRun=True, **_data(subnet, odd)))
    assert direct == expected, (
        f"a dry run naming {odd} queues outside a template gave {direct!r}, expected {expected!r}"
    )

    ec2.modify_launch_template(LaunchTemplateId=lt, DefaultVersion="2")
    got = _refusal(lambda: launch("$Default"))
    assert got == expected, (
        f"a dry run from the default version at {over} queues gave {got!r}, expected {expected!r}"
    )
    ec2.modify_launch_template(LaunchTemplateId=lt, DefaultVersion="1")
    restored = _refusal(lambda: launch("$Default"))
    assert restored == dry, (
        f"a dry run from the default restored to version 1 gave {restored!r}, expected {dry!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
