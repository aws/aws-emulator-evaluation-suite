"""attach-interface-past-m8a-8xlarge-ena-queue-pool-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "attach-interface-past-m8a-8xlarge-ena-queue-pool-rejected"
GROUP = "ena-queues"
SERVICES = ["ec2"]

_AMI_PARAM = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"
_SMALL = "m8a.large"
_POOLED = "m8a.8xlarge"  # large-instance: set only while stopped, so it never runs
_PER_INTERFACE = 32
_POOL = 128


def _refused(fn) -> tuple[str, str]:
    """Code and message of the refusal ``fn`` meets; a call that goes through fails the check."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected AWS to refuse the call; it answered {answer!r}")


def _cleanup(step, *absent: str):
    def go() -> None:
        try:
            step()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in absent:
                raise

    return go


def _zones_for(ec2, *types: str) -> list[str]:
    sets = [{o["Location"] for o in ec2.describe_instance_type_offerings(
        LocationType="availability-zone",
        Filters=[{"Name": "instance-type", "Values": [t]}])["InstanceTypeOfferings"]}
        for t in types]
    up = {z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]}])["AvailabilityZones"]}
    both = sorted(set.intersection(*sets) & up)
    assert both, f"no available zone offers {types!r}"
    return both


def _attachments(ec2, instance_id: str) -> dict[str, dict]:
    """Network interface id -> attachment, for every interface on the instance."""
    inst = ec2.describe_instances(InstanceIds=[instance_id])["Reservations"][0]["Instances"][0]
    found = {n["NetworkInterfaceId"]: n["Attachment"] for n in inst["NetworkInterfaces"]}
    for eni, att in found.items():
        assert re.fullmatch(r"eni-[0-9a-f]{8,17}", eni), f"interface id {eni!r}"
        assert re.fullmatch(r"eni-attach-[0-9a-f]{8,17}", att["AttachmentId"]), (
            f"attachment id {att['AttachmentId']!r} on {eni}")
    return found


def _until(read, ok, what: str):
    """Poll ``read`` until ``ok`` holds of its answer, at most 120 s."""
    deadline = time.monotonic() + 120
    while True:
        got = read()
        if ok(got):
            return got
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} never held; last read {got!r}")
        time.sleep(2)


def _eni_status(ec2, eni: str) -> str:
    return ec2.describe_network_interfaces(
        NetworkInterfaceIds=[eni])["NetworkInterfaces"][0]["Status"]


def _remove_eni(ec2, eni: str) -> None:
    """Detach ``eni`` if it is attached, wait for it to be available, then delete it."""
    nic = ec2.describe_network_interfaces(NetworkInterfaceIds=[eni])["NetworkInterfaces"][0]
    if nic.get("Attachment", {}).get("Status") in ("attaching", "attached"):
        ec2.detach_network_interface(AttachmentId=nic["Attachment"]["AttachmentId"])
    _until(lambda: _eni_status(ec2, eni), lambda s: s == "available", f"{eni} available")
    ec2.delete_network_interface(NetworkInterfaceId=eni)


def _stop_terminate(ec2, instance_id: str) -> None:
    ec2.terminate_instances(InstanceIds=[instance_id])
    # The terminated waiter gives up on a still-pending instance, so poll the state instead.
    deadline = time.monotonic() + 300
    while True:
        resv = ec2.describe_instances(InstanceIds=[instance_id])["Reservations"]
        state = resv[0]["Instances"][0]["State"]["Name"] if resv else "terminated"
        if state == "terminated":
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"instance still {state!r} 300 s after terminate")
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "cap:c5", "concern:negative-classes",
      "concern:representation", "plane:control")
def run(ctx) -> None:
    """Four interfaces at 32 ENA queues fill an m8a.8xlarge network card's pool of 128; a fifth
    attach is refused and leaves its interface detached, and it succeeds once one is detached.

    Reference: https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/ena-queues.html
    """
    ec2 = ctx.client("ec2")
    ami = ctx.client("ssm").get_parameter(Name=_AMI_PARAM)["Parameter"]["Value"]
    mark = ctx.unique_name("sim2real-enapool-")
    tag = [{"Key": "sim2real", "Value": mark}]

    vpc = ec2.create_vpc(CidrBlock="10.95.0.0/16", TagSpecifications=[
        {"ResourceType": "vpc", "Tags": tag}])["Vpc"]["VpcId"]
    ctx.on_cleanup(_cleanup(lambda: ec2.delete_vpc(VpcId=vpc), "InvalidVpcID.NotFound"))

    instance, subnet, no_capacity = None, None, []
    # Capacity varies by zone; one launch attempt in each offering zone.
    for k, zone in enumerate(_zones_for(ec2, _SMALL, _POOLED)):
        subnet = ec2.create_subnet(VpcId=vpc, CidrBlock=f"10.95.{k}.0/24", AvailabilityZone=zone,
                                   TagSpecifications=[{"ResourceType": "subnet", "Tags": tag}],
                                   )["Subnet"]["SubnetId"]
        ctx.on_cleanup(_cleanup(lambda s=subnet: ec2.delete_subnet(SubnetId=s),
                                "InvalidSubnetID.NotFound"))
        try:
            instance = ec2.run_instances(
                ImageId=ami, InstanceType=_SMALL, MinCount=1, MaxCount=1, SubnetId=subnet,
                TagSpecifications=[{"ResourceType": r, "Tags": tag}
                                   for r in ("instance", "volume", "network-interface")],
            )["Instances"][0]["InstanceId"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InsufficientInstanceCapacity":
                raise
            no_capacity.append(zone)
            continue
        ctx.on_cleanup(_cleanup(lambda i=instance: _stop_terminate(ec2, i),
                                "InvalidInstanceID.NotFound"))
        break
    assert instance, f"no zone had {_SMALL} capacity; tried {no_capacity!r}"
    assert re.fullmatch(r"i-[0-9a-f]{8,17}", instance), f"instance id {instance!r}"

    ec2.get_waiter("instance_running").wait(
        InstanceIds=[instance], WaiterConfig={"Delay": 2, "MaxAttempts": 150})
    ec2.stop_instances(InstanceIds=[instance])
    ec2.get_waiter("instance_stopped").wait(
        InstanceIds=[instance], WaiterConfig={"Delay": 2, "MaxAttempts": 200})
    ec2.modify_instance_attribute(InstanceId=instance, InstanceType={"Value": _POOLED})

    (primary, att), = _attachments(ec2, instance).items()
    ec2.modify_network_interface_attribute(
        NetworkInterfaceId=primary,
        Attachment={"AttachmentId": att["AttachmentId"], "EnaQueueCount": _PER_INTERFACE})

    extra = []
    for _ in range(4):
        eni = ec2.create_network_interface(
            SubnetId=subnet, Description=mark,
            TagSpecifications=[{"ResourceType": "network-interface", "Tags": tag}],
        )["NetworkInterface"]["NetworkInterfaceId"]
        ctx.on_cleanup(_cleanup(lambda e=eni: _remove_eni(ec2, e),
                                "InvalidNetworkInterfaceID.NotFound"))
        assert re.fullmatch(r"eni-[0-9a-f]{8,17}", eni), f"created interface id {eni!r}"
        extra.append(eni)
    assert len(set(extra + [primary])) == 5, f"interface ids are not distinct: {extra!r}"

    for index, eni in enumerate(extra[:3], start=1):
        ec2.attach_network_interface(NetworkInterfaceId=eni, InstanceId=instance,
                                     DeviceIndex=index, EnaQueueCount=_PER_INTERFACE)
    full = _until(lambda: _attachments(ec2, instance),
                  lambda a: len(a) == 4 and all(
                      v.get("EnaQueueCount") == _PER_INTERFACE for v in a.values()),
                  f"four interfaces at {_PER_INTERFACE} queues")
    total = sum(v["EnaQueueCount"] for v in full.values())
    assert total == _POOL, f"the four interfaces hold {total!r} ENA queues, not {_POOL}"

    fifth = extra[3]
    code, msg = _refused(lambda: ec2.attach_network_interface(
        NetworkInterfaceId=fifth, InstanceId=instance, DeviceIndex=4,
        EnaQueueCount=_PER_INTERFACE))
    want = ("The sum of ENA queue counts for all interfaces on network card 0 exceeds the "
            f"maximum allowed value of {_POOL}")
    assert (code, msg) == ("InvalidParameterValue", want), (
        f"a fifth interface at {_PER_INTERFACE} queues was refused with {code!r}: {msg!r}")
    status = _eni_status(ec2, fifth)
    assert status == "available", f"the refused interface reads {status!r}, not 'available'"

    ec2.detach_network_interface(AttachmentId=full[extra[2]]["AttachmentId"])
    _until(lambda: _eni_status(ec2, extra[2]), lambda s: s == "available",
           "the detached interface available")
    ec2.attach_network_interface(NetworkInterfaceId=fifth, InstanceId=instance, DeviceIndex=4,
                                 EnaQueueCount=_PER_INTERFACE)
    after = _until(lambda: _attachments(ec2, instance),
                   lambda a: extra[2] not in a and len(a) == 4
                   and a.get(fifth, {}).get("EnaQueueCount") is not None,
                   "the fifth interface attached in the freed share")
    assert after[fifth].get("EnaQueueCount") == _PER_INTERFACE, (
        f"the fifth interface reports {after[fifth].get('EnaQueueCount')!r} ENA queues")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
