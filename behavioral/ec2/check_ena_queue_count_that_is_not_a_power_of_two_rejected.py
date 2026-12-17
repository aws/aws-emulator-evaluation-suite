"""ena-queue-count-that-is-not-a-power-of-two-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "ena-queue-count-that-is-not-a-power-of-two-rejected"
GROUP = "ena-queues"
SERVICES = ["ec2"]

_TYPE = "m6i.2xlarge"
_IMAGE = "resolve:ssm:/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"


def _dry_answer(ec2, subnet: str, queues: int) -> tuple[str, str]:
    """The (code, message) of a DryRun launch asking for ``queues`` on the primary interface."""
    try:
        result = ec2.run_instances(
            ImageId=_IMAGE,
            InstanceType=_TYPE,
            MinCount=1,
            MaxCount=1,
            NetworkInterfaces=[
                {"DeviceIndex": 0, "SubnetId": subnet, "DeleteOnTermination": True,
                 "EnaQueueCount": queues}
            ],
            DryRun=True,
        )
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"a DryRun request launched for real: {result!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """An ENA queue count must be a power of 2: within the type's per-interface maximum, a DryRun
    launch at 2 or 4 passes validation, while 3, 6 and 0 are refused for their form.

    Reference: https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/ena-queues.html
    """
    ec2 = ctx.client("ec2")
    net = ctx.network()
    offered = {
        o["Location"]
        for o in ec2.describe_instance_type_offerings(
            LocationType="availability-zone",
            Filters=[{"Name": "instance-type", "Values": [_TYPE]}],
        )["InstanceTypeOfferings"]
    }
    zones = [z for z in net.availability_zones if z in offered]
    assert zones, f"no zone of the network offers {_TYPE}; offered in {sorted(offered)!r}"
    subnet = net.subnets[zones[0]]
    maximum = ec2.describe_instance_types(InstanceTypes=[_TYPE])["InstanceTypes"][0]["NetworkInfo"][
        "NetworkCards"
    ][0]["MaximumEnaQueueCountPerInterface"]
    assert maximum == 8, f"{_TYPE} reports {maximum!r} ENA queues per interface at most, not 8"

    for legal in (2, 4):
        got = _dry_answer(ec2, subnet, legal)
        assert got == ("DryRunOperation", "Request would have succeeded, but DryRun flag is set."), (
            f"{legal} queues on one interface answered {got!r}"
        )

    for malformed in (3, 6, 0):
        got = _dry_answer(ec2, subnet, malformed)
        assert got == (
            "InvalidParameterValue", "The ENA queue count specified must be a power of 2"
        ), f"{malformed} queues on one interface answered {got!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
