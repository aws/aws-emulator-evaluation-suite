"""cold-hdd-root-volume-at-launch-rejected-while-a-cold-hdd-data-volume-is-accepted."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "cold-hdd-root-volume-at-launch-rejected-while-a-cold-hdd-data-volume-is-accepted"
GROUP = "error-semantics"
SERVICES = ["ec2"]

_TYPE = "t3.micro"
_AMI_PARAM = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"
# sc1 volumes start at 125 GiB.
_HDD_GIB = 125
# The boot-capable volume types, in the order the refusal lists them.
_BOOT_TYPES = ("standard", "io1", "gp2", "io2", "gp3", "gp3a", "io2a")
_DRY_RUN_MESSAGE = "Request would have succeeded, but DryRun flag is set."


def _error(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` raises; an unexpected success raises too."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected the request to be refused, but it succeeded: {result!r}")


def _subnet(ec2, net) -> str:
    offered = {
        o["Location"]
        for o in ec2.describe_instance_type_offerings(
            LocationType="availability-zone",
            Filters=[{"Name": "instance-type", "Values": [_TYPE]}],
        )["InstanceTypeOfferings"]
    }
    usable = [az for az in net.availability_zones if az in offered]
    assert usable, f"no zone of the network {net.availability_zones!r} offers {_TYPE}"
    return net.subnets[usable[0]]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """RunInstances validation under DryRun refuses an sc1 root volume BootForVolumeTypeUnsupported,
    while the same dry run with a gp3 root and the sc1 volume as a data device would succeed.
    """
    ec2 = ctx.client("ec2")
    ami = ctx.client("ssm").get_parameter(Name=_AMI_PARAM)["Parameter"]["Value"]
    images = ec2.describe_images(ImageIds=[ami])["Images"]
    assert len(images) == 1, f"the public AL2023 image resolved to {len(images)} image(s)"
    root = images[0]["RootDeviceName"]
    subnet = _subnet(ec2, ctx.network())

    def launch(mappings):
        return lambda: ec2.run_instances(
            DryRun=True,
            ImageId=ami,
            InstanceType=_TYPE,
            MinCount=1,
            MaxCount=1,
            SubnetId=subnet,
            BlockDeviceMappings=mappings,
        )

    gp3_root = {"DeviceName": root, "Ebs": {"VolumeType": "gp3", "DeleteOnTermination": True}}
    hdd = {"VolumeType": "sc1", "VolumeSize": _HDD_GIB, "DeleteOnTermination": True}

    plain = _error(launch([gp3_root]))
    assert plain == ("DryRunOperation", _DRY_RUN_MESSAGE), f"a gp3 root dry run answered {plain!r}"

    data = _error(launch([gp3_root, {"DeviceName": "/dev/sdf", "Ebs": hdd}]))
    assert data == ("DryRunOperation", _DRY_RUN_MESSAGE), (
        f"an sc1 data volume beside a gp3 root answered {data!r}"
    )

    refused = _error(launch([{"DeviceName": root, "Ebs": hdd}]))
    expected = (
        f"The {hdd['VolumeType']} volume type cannot be used for boot volumes. Please use a "
        f"supported boot volume type: {','.join(_BOOT_TYPES)}."
    )
    assert refused == ("BootForVolumeTypeUnsupported", expected), (
        f"an sc1 root volume answered {refused!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
