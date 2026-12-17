"""ena-queue-count-above-the-interface-and-card-maximums-rejected-while-both-maximums-launch."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "ena-queue-count-above-the-interface-and-card-maximums-rejected-while-both-maximums-launch"
GROUP = "ena-queue-limits"
SERVICES = ["ec2"]

#: A type with configurable ENA queues: 16 queues per interface at most, 64 per network card.
_TYPE = "m8i.4xlarge"
_PER_INTERFACE_MAX = 16
_CARD_POOL = 64


def _refusal(fn, adopt):
    """The (code, message) a refused call raises; an accepted call is adopted for teardown, then fails."""
    try:
        answer = fn()
    except ClientError as exc:
        err = exc.response.get("Error", {})
        return err.get("Code"), err.get("Message")
    adopt(answer)
    raise AssertionError(f"the launch was expected to be refused but was accepted: {answer!r}")


def _wait_s(ctx, cap_s):
    left = ctx.time_left()
    return cap_s if left is None else max(5.0, min(cap_s, left - 10.0))


def _states(ec2, ids):
    found = {}
    for page in ec2.get_paginator("describe_instances").paginate(InstanceIds=list(ids)):
        for res in page["Reservations"]:
            for inst in res["Instances"]:
                found[inst["InstanceId"]] = inst
    return found


def _terminate(ctx, ec2, ids):
    """Terminate the instances and wait until each one reads terminated."""
    try:
        ec2.terminate_instances(InstanceIds=list(ids))
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "InvalidInstanceID.NotFound":
            raise
        return
    deadline = time.monotonic() + _wait_s(ctx, 600.0)
    while True:
        try:
            states = {i: s["State"]["Name"] for i, s in _states(ec2, ids).items()}
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidInstanceID.NotFound":
                raise
            return
        if all(v == "terminated" for v in states.values()):
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"instances not terminated in time: {states!r}")
        time.sleep(2)


def _read_back(ctx, ec2, instance_id, nics):
    """The instance as DescribeInstances lists it once all ``nics`` interfaces are attached."""
    deadline = time.monotonic() + _wait_s(ctx, 120.0)
    last = None
    while True:
        try:
            last = _states(ec2, [instance_id]).get(instance_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidInstanceID.NotFound":
                raise
        if last is not None and len(last.get("NetworkInterfaces", [])) == nics:
            return last
        if time.monotonic() > deadline:
            raise AssertionError(f"the launched instance never listed {nics} interfaces: {last!r}")
        time.sleep(2)


def _amazon_linux(ec2):
    """The newest Amazon-owned Amazon Linux 2023 x86_64 image."""
    images = ec2.describe_images(
        Owners=["amazon"],
        Filters=[
            {"Name": "name", "Values": ["al2023-ami-2023.*-kernel-6.*-x86_64"]},
            {"Name": "state", "Values": ["available"]},
            {"Name": "architecture", "Values": ["x86_64"]},
        ],
    )["Images"]
    assert images, "no Amazon-owned Amazon Linux 2023 x86_64 image is listed"
    return max(images, key=lambda i: i["CreationDate"])["ImageId"]


def _zone_subnet(ec2, net):
    offered = {
        o["Location"]
        for o in ec2.describe_instance_type_offerings(
            LocationType="availability-zone",
            Filters=[{"Name": "instance-type", "Values": [_TYPE]}],
        )["InstanceTypeOfferings"]
    }
    zones = [z for z in net.availability_zones if z in offered]
    assert zones, f"no zone of the network offers {_TYPE}; offered: {sorted(offered)!r}"
    return [net.subnets[z] for z in zones]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """A launch asking more ENA queues than one interface or the network card allows is refused
    with no instance made, while the interface maximum on four interfaces, the card's whole pool,
    launches and reads back on every attachment.

    Reference: https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/ena-queues.html
    """
    ec2 = ctx.client("ec2")
    net = ctx.network()
    subnets = _zone_subnet(ec2, net)
    group = net.security_group_id
    image = _amazon_linux(ec2)
    marker = ctx.unique_name("sim2real-enaq-")

    def launch(counts, label, subnet=subnets[0]):
        nics = []
        for index, count in enumerate(counts):
            nic = {"DeviceIndex": index, "SubnetId": subnet, "Groups": [group]}
            if count is not None:
                nic["EnaQueueCount"] = count
            nics.append(nic)
        tag = [{"Key": "sim2real", "Value": f"{marker}-{label}"}]
        return ec2.run_instances(
            ImageId=image, InstanceType=_TYPE, MinCount=1, MaxCount=1, NetworkInterfaces=nics,
            TagSpecifications=[{"ResourceType": rt, "Tags": tag}
                               for rt in ("instance", "network-interface", "volume")],
        )

    def adopt(answer):
        ids = [i["InstanceId"] for i in answer["Instances"]]
        ctx.on_cleanup(lambda ids=ids: _terminate(ctx, ec2, ids))

    over_interface = _refusal(lambda: launch([_PER_INTERFACE_MAX + 1], "over-nic"), adopt)
    assert over_interface == (
        "InvalidParameterValue",
        "The ENA queue count for an interface on network card 0 exceeds the maximum allowed "
        f"value of {_PER_INTERFACE_MAX}",
    ), f"{_PER_INTERFACE_MAX + 1} queues on one interface answered {over_interface!r}"

    # Four interfaces at the per-interface maximum fill the pool; one more queue overflows it.
    over_card = _refusal(lambda: launch([_PER_INTERFACE_MAX] * 4 + [1], "over-card"), adopt)
    assert over_card == (
        "InvalidParameterValue",
        "The sum of ENA queue counts for all interfaces on network card 0 exceeds the maximum "
        f"allowed value of {_CARD_POOL}",
    ), f"{_CARD_POOL + 1} queues across five interfaces answered {over_card!r}"

    for label in ("over-nic", "over-card"):
        made = [
            inst["InstanceId"]
            for page in ec2.get_paginator("describe_instances").paginate(
                Filters=[{"Name": "tag:sim2real", "Values": [f"{marker}-{label}"]}])
            for res in page["Reservations"] for inst in res["Instances"]
        ]
        assert made == [], f"a refused launch ({label}) still left instances: {len(made)}"

    counts = [_PER_INTERFACE_MAX] * 4
    answer = None
    for subnet in subnets:
        # A zone without spare capacity for the type answers so; the next offering zone is used.
        try:
            answer = launch(counts, "at-limit", subnet)
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InsufficientInstanceCapacity":
                raise
    assert answer is not None, f"none of the offering zones had {_TYPE} capacity"
    ids = [i["InstanceId"] for i in answer["Instances"]]
    ctx.on_cleanup(lambda ids=ids: _terminate(ctx, ec2, ids))
    assert len(ids) == 1 and ids[0].startswith("i-"), f"the launch returned ids {ids!r}"

    inst = _read_back(ctx, ec2, ids[0], len(counts))
    by_index = {
        n["Attachment"]["DeviceIndex"]: n["Attachment"].get("EnaQueueCount")
        for n in inst["NetworkInterfaces"]
    }
    assert by_index == dict(enumerate(counts)), (
        f"attachments read back queue counts {by_index!r}, expected {dict(enumerate(counts))!r}"
    )
    assert sum(by_index.values()) == _CARD_POOL, (
        f"the attached queues total {sum(by_index.values())}, expected the pool of {_CARD_POOL}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
