"""ena-queue-counts-above-the-m6i-24xlarge-interface-and-card-limits-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "ena-queue-counts-above-the-m6i-24xlarge-interface-and-card-limits-rejected"
GROUP = "ena-queues"
SERVICES = ["ec2"]

# large-instance: every launch request is a DryRun, so no instance of this type ever runs
_TYPE = "m6i.24xlarge"
_IMAGE = "resolve:ssm:/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"
_WOULD_SUCCEED = ("DryRunOperation", "Request would have succeeded, but DryRun flag is set.")


def _answer(fn) -> tuple[str, str]:
    """The (code, message) a DryRun request answers with; a real launch raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"a DryRun request launched for real: {result!r}")


def _dry_launch(ec2, subnet: str, queue_counts: list[int]):
    interfaces = [
        {"DeviceIndex": index, "SubnetId": subnet, "DeleteOnTermination": True, "EnaQueueCount": q}
        for index, q in enumerate(queue_counts)
    ]
    return _answer(
        lambda: ec2.run_instances(
            ImageId=_IMAGE,
            InstanceType=_TYPE,  # large-instance: DryRun only, never launched
            MinCount=1,
            MaxCount=1,
            NetworkInterfaces=interfaces,
            DryRun=True,
        )
    )


@tags("axis:rejection", "cap:c1", "cap:c5", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """On m6i.24xlarge one interface takes at most 32 ENA queues and network card 0 at most 120 in
    all: a DryRun launch at each limit passes validation, and one past either is refused.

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

    card = ec2.describe_instance_types(InstanceTypes=[_TYPE])["InstanceTypes"][0]["NetworkInfo"][
        "NetworkCards"
    ][0]
    per_interface = card["MaximumEnaQueueCountPerInterface"]
    pool = card["MaximumEnaQueueCount"]
    assert (per_interface, pool) == (32, 120), (
        f"{_TYPE} reports (per interface, card pool) of {(per_interface, pool)!r}, not (32, 120)"
    )

    got = _dry_launch(ec2, subnet, [per_interface])
    assert got == _WOULD_SUCCEED, f"one interface at {per_interface} queues answered {got!r}"

    got = _dry_launch(ec2, subnet, [2 * per_interface])
    assert got == (
        "InvalidParameterValue",
        f"The ENA queue count for an interface on network card 0 exceeds the maximum allowed "
        f"value of {per_interface}",
    ), f"one interface at {2 * per_interface} queues answered {got!r}"

    full_card = [32, 32, 32, 16, 8]
    assert sum(full_card) == pool, f"the full-card split sums to {sum(full_card)}, not {pool}"
    got = _dry_launch(ec2, subnet, full_card)
    assert got == _WOULD_SUCCEED, f"interfaces summing to the pool of {pool} answered {got!r}"

    over_card = [32, 32, 32, 32]
    got = _dry_launch(ec2, subnet, over_card)
    assert got == (
        "InvalidParameterValue",
        f"The sum of ENA queue counts for all interfaces on network card 0 exceeds the maximum "
        f"allowed value of {pool}",
    ), f"interfaces summing to {sum(over_card)} queues, each within its own maximum, answered {got!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
