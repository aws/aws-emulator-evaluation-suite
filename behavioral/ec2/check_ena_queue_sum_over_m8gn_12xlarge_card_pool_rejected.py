"""ena-queue-sum-over-m8gn-12xlarge-card-pool-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "ena-queue-sum-over-m8gn-12xlarge-card-pool-rejected"
GROUP = "ena-queues"
SERVICES = ["ec2"]

_TYPE = "m8gn.12xlarge"  # large-instance: its 64-queue interface maximum and 192-queue pool are the claim
_IMAGE_PARAM = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-arm64"
_EACH = 64
_CARD_POOL = 192


def _try(fn):
    """(result, code, message) for ``fn``: the result when it succeeds, else the refusal."""
    try:
        return fn(), None, None
    except ClientError as exc:
        return None, exc.response["Error"]["Code"], exc.response["Error"]["Message"]


def _zone(ec2, itype):
    """The first available zone that offers ``itype``."""
    offered = {
        o["Location"]
        for o in ec2.describe_instance_type_offerings(
            LocationType="availability-zone",
            Filters=[{"Name": "instance-type", "Values": [itype]}],
        )["InstanceTypeOfferings"]
    }
    candidates = sorted(
        z["ZoneName"]
        for z in ec2.describe_availability_zones(
            Filters=[{"Name": "state", "Values": ["available"]}]
        )["AvailabilityZones"]
        if z["ZoneName"] in offered
    )
    assert candidates, f"no available zone offers {itype!r}; offerings: {sorted(offered)!r}"
    return candidates[0]


def _delete_backing_off(fn, absent_code, attempts=8):
    """A delete that waits out a terminating instance's hold on the resource, then gives up."""
    for attempt in range(attempts):
        try:
            fn()
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == absent_code:
                return
            held = code in ("DependencyViolation", "InvalidNetworkInterface.InUse")
            if not held or attempt == attempts - 1:
                raise
            time.sleep(min(2 ** attempt, 30))


def _stop_existing(ec2, instance_id):
    try:
        ec2.terminate_instances(InstanceIds=[instance_id])
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "InvalidInstanceID.NotFound":
            return
        raise
    ec2.get_waiter("instance_terminated").wait(
        InstanceIds=[instance_id], WaiterConfig={"Delay": 2, "MaxAttempts": 150}
    )


def _queues_by_device(ec2, instance_id, want_devices, budget_s=120.0):
    """{device index: EnaQueueCount} once every wanted device reads as attached."""
    deadline = time.monotonic() + budget_s
    while True:
        inst = ec2.describe_instances(InstanceIds=[instance_id])["Reservations"][0]["Instances"][0]
        view = {
            n["Attachment"]["DeviceIndex"]: (n["Attachment"]["Status"],
                                             n["Attachment"].get("EnaQueueCount"))
            for n in inst["NetworkInterfaces"]
        }
        if set(view) == set(want_devices) and all(s == "attached" for s, _ in view.values()):
            return {d: q for d, (_, q) in view.items()}
        if time.monotonic() > deadline:
            raise AssertionError(f"attachments never settled; last view {view!r}")
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "cap:c5", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Three 64-queue interfaces fill the 192-queue pool of m8gn.12xlarge network card 0, and a
    fourth 64-queue attach is refused for exceeding the pool and leaves that interface detached.

    Reference: https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/ena-queues.html
    """
    ec2 = ctx.client("ec2")
    ssm = ctx.client("ssm")
    marker = ctx.unique_name("sim2real-enaq-pool-")
    tagset = [{"Key": "sim2real", "Value": marker}]

    image = ssm.get_parameter(Name=_IMAGE_PARAM)["Parameter"]["Value"]
    assert image.startswith("ami-"), f"{_IMAGE_PARAM} resolved to {image!r}"
    zone = _zone(ec2, _TYPE)

    vpc_id = ec2.create_vpc(
        CidrBlock="10.95.0.0/16",
        TagSpecifications=[{"ResourceType": "vpc", "Tags": tagset}],
    )["Vpc"]["VpcId"]
    ctx.on_cleanup(lambda: _delete_backing_off(lambda: ec2.delete_vpc(VpcId=vpc_id),
                                               "InvalidVpcID.NotFound"))
    subnet_id = ec2.create_subnet(
        VpcId=vpc_id, CidrBlock="10.95.2.0/24", AvailabilityZone=zone,
        TagSpecifications=[{"ResourceType": "subnet", "Tags": tagset}],
    )["Subnet"]["SubnetId"]
    ctx.on_cleanup(lambda: _delete_backing_off(lambda: ec2.delete_subnet(SubnetId=subnet_id),
                                               "InvalidSubnetID.NotFound"))

    # Interfaces exist before the instance, so their deletes run once it has terminated.
    spare = []
    for n in range(3):
        eni_id = ec2.create_network_interface(
            SubnetId=subnet_id, Description=f"sim2real pool interface {n + 1}",
            TagSpecifications=[{"ResourceType": "network-interface", "Tags": tagset}],
        )["NetworkInterface"]["NetworkInterfaceId"]
        ctx.on_cleanup(lambda e=eni_id: _delete_backing_off(
            lambda: ec2.delete_network_interface(NetworkInterfaceId=e),
            "InvalidNetworkInterfaceID.NotFound"))
        spare.append(eni_id)

    instance_id = ec2.run_instances(
        ImageId=image, InstanceType=_TYPE, MinCount=1, MaxCount=1,
        NetworkInterfaces=[{"DeviceIndex": 0, "SubnetId": subnet_id, "EnaQueueCount": _EACH}],
        TagSpecifications=[{"ResourceType": kind, "Tags": tagset}
                           for kind in ("instance", "volume", "network-interface")],
    )["Instances"][0]["InstanceId"]
    ctx.on_cleanup(lambda: _stop_existing(ec2, instance_id))
    ec2.get_waiter("instance_running").wait(
        InstanceIds=[instance_id], WaiterConfig={"Delay": 2, "MaxAttempts": 150}
    )

    for device, eni_id in ((1, spare[0]), (2, spare[1])):
        ec2.attach_network_interface(NetworkInterfaceId=eni_id, InstanceId=instance_id,
                                     DeviceIndex=device, EnaQueueCount=_EACH)
    full = _queues_by_device(ec2, instance_id, [0, 1, 2])
    assert full == {0: _EACH, 1: _EACH, 2: _EACH}, f"queues per device were {full!r}"
    assert sum(full.values()) == _CARD_POOL, f"the three interfaces hold {sum(full.values())}"

    done, code, message = _try(lambda: ec2.attach_network_interface(
        NetworkInterfaceId=spare[2], InstanceId=instance_id, DeviceIndex=3, EnaQueueCount=_EACH))
    assert done is None, (
        f"a fourth {_EACH}-queue interface overflows the {_CARD_POOL}-queue pool, "
        f"yet the attach succeeded: {done!r}"
    )
    assert code == "InvalidParameterValue", f"pool overflow refused with {code!r}: {message!r}"
    expected = (
        "The sum of ENA queue counts for all interfaces on network card 0 exceeds the "
        f"maximum allowed value of {_CARD_POOL}"
    )
    assert message == expected, f"refusal message was {message!r}, expected {expected!r}"

    left_out = ec2.describe_network_interfaces(
        NetworkInterfaceIds=[spare[2]])["NetworkInterfaces"][0]
    assert left_out["Status"] == "available" and "Attachment" not in left_out, (
        f"the refused interface reads status {left_out['Status']!r}, "
        f"attachment {left_out.get('Attachment')!r}"
    )
    still = _queues_by_device(ec2, instance_id, [0, 1, 2])
    assert still == full, f"the refusal changed the attached interfaces: {still!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
