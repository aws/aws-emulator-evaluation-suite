"""ena-queues-m8gb-8xlarge-launch-over-128-per-card-or-attach-over-32-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "ena-queues-m8gb-8xlarge-launch-over-128-per-card-or-attach-over-32-rejected"
GROUP = "ena-queues"
SERVICES = ["ec2"]

_TYPE = "m8gb.8xlarge"  # large-instance: the 32 and 128 ENA queue limits belong to this size
_MAX_EACH = 32
_POOL = 128
_IMAGE = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-arm64"


def _refused(call) -> tuple[str, str]:
    """(code, message) that ``call`` fails with; raises when AWS accepts it instead."""
    try:
        answer = call()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err["Message"]
    raise AssertionError(f"expected a refusal, AWS answered {answer!r}")


def _undo(step, *missing: str):
    """Teardown wrapper: re-raise anything but the resource's not-found codes."""

    def _run() -> None:
        try:
            step()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in missing:
                raise

    return _run


def _gone(ec2, instance_id: str) -> None:
    ec2.terminate_instances(InstanceIds=[instance_id])
    ec2.get_waiter("instance_terminated").wait(
        InstanceIds=[instance_id], WaiterConfig={"Delay": 2, "MaxAttempts": 150}
    )


def _free(ec2, eni: str, budget_s: float = 180.0) -> str:
    """Wait for an interface to read 'available' and return that status."""
    stop = time.monotonic() + budget_s
    while True:
        state = ec2.describe_network_interfaces(NetworkInterfaceIds=[eni])[
            "NetworkInterfaces"
        ][0]["Status"]
        if state == "available" or time.monotonic() > stop:
            return state
        time.sleep(2)


def _remove_eni(ec2, eni: str) -> None:
    state = _free(ec2, eni)
    if state != "available":
        raise AssertionError(f"interface still {state!r}; not deleting it while attached")
    ec2.delete_network_interface(NetworkInterfaceId=eni)


def _card_zero(ec2, instance_id: str, want: list[int], budget_s: float = 120.0) -> list[int]:
    """Poll the sorted ENA queue counts of the attached interfaces until they equal ``want``."""
    stop = time.monotonic() + budget_s
    while True:
        res = ec2.describe_instances(InstanceIds=[instance_id])["Reservations"]
        nics = res[0]["Instances"][0]["NetworkInterfaces"]
        seen = sorted(
            n["Attachment"].get("EnaQueueCount", -1)
            for n in nics
            if n["Attachment"]["Status"] == "attached" and n["Attachment"]["NetworkCardIndex"] == 0
        )
        if seen == want or time.monotonic() > stop:
            assert seen == want, f"card 0 queue counts read {seen!r}, expected {want!r}"
            return seen
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """m8gb.8xlarge pools 128 ENA queues on network card 0 and caps an interface at 32: a launch at
    4 x 32 = 128 starts while 129 is refused, an attach of 1 more to the full card is refused, and
    with two interfaces detached one asking 64 is refused while 32 and 32 refill the card.

    Reference: https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/ena-queues.html
    """
    ec2 = ctx.client("ec2")
    marker = ctx.unique_name("sim2real-enagb-")
    tagset = [{"Key": "sim2real", "Value": marker}]
    pool_msg = (
        "The sum of ENA queue counts for all interfaces on network card 0 exceeds the maximum "
        f"allowed value of {_POOL}"
    )

    vpc_id = ec2.create_vpc(
        CidrBlock="10.128.0.0/16", TagSpecifications=[{"ResourceType": "vpc", "Tags": tagset}]
    )["Vpc"]["VpcId"]
    ctx.on_cleanup(_undo(lambda: ec2.delete_vpc(VpcId=vpc_id), "InvalidVpcID.NotFound"))

    zones_with_type = {
        row["Location"]
        for row in ec2.describe_instance_type_offerings(
            LocationType="availability-zone",
            Filters=[{"Name": "instance-type", "Values": [_TYPE]}],
        )["InstanceTypeOfferings"]
    }
    usable = sorted(
        z["ZoneName"]
        for z in ec2.describe_availability_zones(
            Filters=[{"Name": "state", "Values": ["available"]}]
        )["AvailabilityZones"]
        if z["ZoneName"] in zones_with_type
    )
    assert usable, f"no available zone offers {_TYPE}: {sorted(zones_with_type)!r}"

    def prepare(slot: int) -> tuple[str, str]:
        """Subnet in zone ``slot`` plus one standalone interface offered to the full card."""
        sid = ec2.create_subnet(
            VpcId=vpc_id, CidrBlock=f"10.128.{32 + slot}.0/24", AvailabilityZone=usable[slot],
            TagSpecifications=[{"ResourceType": "subnet", "Tags": tagset}],
        )["Subnet"]["SubnetId"]
        ctx.on_cleanup(
            _undo(lambda x=sid: ec2.delete_subnet(SubnetId=x), "InvalidSubnetID.NotFound")
        )
        nic = ec2.create_network_interface(
            SubnetId=sid, Description=f"{marker} attach target",
            TagSpecifications=[{"ResourceType": "network-interface", "Tags": tagset}],
        )["NetworkInterface"]["NetworkInterfaceId"]
        ctx.on_cleanup(
            _undo(lambda n=nic: _remove_eni(ec2, n), "InvalidNetworkInterfaceID.NotFound")
        )
        return sid, nic

    ami = ctx.client("ssm").get_parameter(Name=_IMAGE)["Parameter"]["Value"]

    def start(sid: str, counts: list[int]):
        return ec2.run_instances(
            ImageId=ami, InstanceType=_TYPE, MinCount=1, MaxCount=1,
            NetworkInterfaces=[
                {"DeviceIndex": i, "NetworkCardIndex": 0, "SubnetId": sid,
                 "EnaQueueCount": q, "DeleteOnTermination": True}
                for i, q in enumerate(counts)
            ],
            TagSpecifications=[
                {"ResourceType": kind, "Tags": tagset}
                for kind in ("instance", "volume", "network-interface")
            ],
        )

    subnet_id, extra = prepare(0)
    over = [_MAX_EACH] * 4 + [1]
    code, msg = _refused(lambda: start(subnet_id, over))
    assert code == "InvalidParameterValue", f"a launch asking {sum(over)} queues gave {code!r}"
    assert msg == pool_msg, f"a launch asking {sum(over)} queues gave message {msg!r}"
    stray = ec2.describe_instances(
        Filters=[{"Name": "tag:sim2real", "Values": [marker]}]
    )["Reservations"]
    assert stray == [], f"the refused launch left {len(stray)} reservation(s) tagged with this run"

    # Launched interfaces detached later lose delete-on-termination; this net, registered before
    # the instance's, deletes them once the instance is gone.
    detached: list[str] = []

    def _drop_detached() -> None:
        for n in detached:
            _undo(lambda n=n: _remove_eni(ec2, n), "InvalidNetworkInterfaceID.NotFound")()

    ctx.on_cleanup(_drop_detached)

    # Zone capacity for a size comes and goes; the next offered zone is tried on that code only.
    full = [_MAX_EACH] * 4
    iid = None
    for slot in range(len(usable)):
        if slot:
            subnet_id, extra = prepare(slot)
        try:
            iid = start(subnet_id, full)["Instances"][0]["InstanceId"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InsufficientInstanceCapacity":
                raise
            continue
        ctx.on_cleanup(_undo(lambda x=iid: _gone(ec2, x), "InvalidInstanceID.NotFound"))
        break
    assert iid, f"no capacity for {_TYPE} in any of {usable!r}"
    ec2.get_waiter("instance_running").wait(
        InstanceIds=[iid], WaiterConfig={"Delay": 2, "MaxAttempts": 150}
    )
    _card_zero(ec2, iid, full)

    def plug(nic: str, device: int, queues: int):
        return ec2.attach_network_interface(
            NetworkInterfaceId=nic, InstanceId=iid, DeviceIndex=device,
            NetworkCardIndex=0, EnaQueueCount=queues,
        )

    # The card holds 128 already, so one more queue on a fifth interface breaks only the pool.
    code, msg = _refused(lambda: plug(extra, 4, 1))
    assert code == "InvalidParameterValue", f"attaching 1 queue to the full card gave {code!r}"
    assert msg == pool_msg, f"attaching 1 queue to the full card gave message {msg!r}"
    left = _free(ec2, extra, budget_s=0)
    assert left == "available", f"the refused interface reads {left!r}, not 'available'"
    _card_zero(ec2, iid, full)

    nics = ec2.describe_instances(InstanceIds=[iid])["Reservations"][0]["Instances"][0][
        "NetworkInterfaces"
    ]
    by_device = {n["Attachment"]["DeviceIndex"]: n for n in nics}
    for device in (2, 3):
        nic = by_device[device]
        detached.append(nic["NetworkInterfaceId"])
        ec2.detach_network_interface(AttachmentId=nic["Attachment"]["AttachmentId"])
    for nic in detached:
        state = _free(ec2, nic)
        assert state == "available", f"a detached interface reads {state!r}, not 'available'"
    _card_zero(ec2, iid, [_MAX_EACH, _MAX_EACH])

    # Attach checks the power-of-2 rule first, so the next count over the cap is 64; 64 + 64 stays
    # inside the pool, so only the per-interface cap applies.
    code, msg = _refused(lambda: plug(detached[0], 2, _MAX_EACH * 2))
    assert code == "InvalidParameterValue", f"attaching with 64 queues gave {code!r}"
    assert msg == (
        "The ENA queue count for an interface on network card 0 exceeds the maximum allowed "
        f"value of {_MAX_EACH}"
    ), f"attaching with 64 queues gave message {msg!r}"
    left = _free(ec2, detached[0], budget_s=0)
    assert left == "available", f"the refused interface reads {left!r}, not 'available'"
    _card_zero(ec2, iid, [_MAX_EACH, _MAX_EACH])

    # The same interfaces at 32 each are accepted and fill the pool exactly again.
    plug(detached[0], 2, _MAX_EACH)
    plug(detached[1], 3, _MAX_EACH)
    _card_zero(ec2, iid, full)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
