"""m6in-large-attach-above-two-ena-queues-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "m6in-large-attach-above-two-ena-queues-rejected"
GROUP = "ena-queues"
SERVICES = ["ec2"]

_TYPE = "m6in.large"
# Documented maximum ENA queues per interface for m6in.large.
_PER_INTERFACE_MAX = 2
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


def _until(read, ok, what: str, budget_s: float):
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if ok(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached within {budget_s:.0f}s; last read {value!r}")
        time.sleep(2)


def _tagged(kind: str, label: str) -> list[dict]:
    return [{"ResourceType": kind, "Tags": [{"Key": "sim2real", "Value": label}]}]


def _instance(ec2, instance_id: str) -> dict:
    return ec2.describe_instances(InstanceIds=[instance_id])["Reservations"][0]["Instances"][0]


def _visible(ec2, instance_id: str):
    # A new instance id can read as not found for a moment after RunInstances returns it.
    try:
        return _instance(ec2, instance_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "InvalidInstanceID.NotFound":
            return None
        raise


def _terminate(ec2, instance_id: str, budget_s: float) -> None:
    ec2.terminate_instances(InstanceIds=[instance_id])
    _until(lambda: _instance(ec2, instance_id)["State"]["Name"],
           lambda s: s == "terminated", f"termination of the {_TYPE} instance", budget_s)


def _delete_eni(ec2, eni_id: str, budget_s: float) -> None:
    # The interface turns available only after the instance holding it has terminated.
    _until(lambda: ec2.describe_network_interfaces(
               NetworkInterfaceIds=[eni_id])["NetworkInterfaces"][0]["Status"],
           lambda s: s == "available", "the secondary interface becoming available", budget_s)
    ec2.delete_network_interface(NetworkInterfaceId=eni_id)


def _shaped(value: str, prefix: str) -> None:
    """Fail unless ``value`` has the documented ``<prefix>-<hex>`` id form."""
    assert re.fullmatch(rf"{prefix}-[0-9a-f]{{8,17}}", value or ""), (
        f"a {prefix} id read back as {len(value or '')} chars not of the {prefix}-<hex> form"
    )


@tags("axis:rejection", "cap:c1", "cap:c5", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """On m6in.large an interface takes at most 2 ENA queues: attaching one with 4, or with 3 (not a
    power of 2), to a running instance is refused and leaves it detached; with 2 it is applied.

    Reference: https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/ena-queues.html
    """
    ec2 = ctx.client("ec2")
    ssm = ctx.client("ssm")
    label = ctx.unique_name("sim2real-enaq-")
    left = ctx.time_left()
    wait_s = 600.0 if left is None else max(60.0, min(600.0, left / 4))

    image = ssm.get_parameter(Name=_AMI_PARAM)["Parameter"]["Value"]
    offered = {o["Location"] for o in ec2.describe_instance_type_offerings(
        LocationType="availability-zone",
        Filters=[{"Name": "instance-type", "Values": [_TYPE]}])["InstanceTypeOfferings"]}
    zones = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]}])["AvailabilityZones"]
        if z["ZoneName"] in offered)
    assert zones, f"no available zone offers {_TYPE}; offerings were {sorted(offered)!r}"

    vpc_id = ec2.create_vpc(CidrBlock="10.61.0.0/16",
                            TagSpecifications=_tagged("vpc", label))["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_vpc(VpcId=vpc_id), "InvalidVpcID.NotFound"))
    _shaped(vpc_id, "vpc")
    subnet_id = ec2.create_subnet(VpcId=vpc_id, CidrBlock="10.61.1.0/24",
                                  AvailabilityZone=zones[0],
                                  TagSpecifications=_tagged("subnet", label))["Subnet"]["SubnetId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_subnet(SubnetId=subnet_id),
                             "InvalidSubnetID.NotFound"))
    _shaped(subnet_id, "subnet")

    eni_id = ec2.create_network_interface(
        SubnetId=subnet_id, Description=label,
        TagSpecifications=_tagged("network-interface", label),
    )["NetworkInterface"]["NetworkInterfaceId"]
    ctx.on_cleanup(_teardown(lambda: _delete_eni(ec2, eni_id, wait_s),
                             "InvalidNetworkInterfaceID.NotFound"))
    _shaped(eni_id, "eni")

    instance_id = ec2.run_instances(
        ImageId=image, InstanceType=_TYPE, MinCount=1, MaxCount=1,
        NetworkInterfaces=[{"DeviceIndex": 0, "SubnetId": subnet_id,
                            "EnaQueueCount": _PER_INTERFACE_MAX}],
        TagSpecifications=_tagged("instance", label) + _tagged("volume", label),
    )["Instances"][0]["InstanceId"]
    ctx.on_cleanup(_teardown(lambda: _terminate(ec2, instance_id, wait_s),
                             "InvalidInstanceID.NotFound"))
    _shaped(instance_id, "i")

    running = _until(lambda: _visible(ec2, instance_id),
                     lambda i: i is not None and i["State"]["Name"] == "running", "the instance running", wait_s)
    primary = [n["Attachment"].get("EnaQueueCount") for n in running["NetworkInterfaces"]
               if n["Attachment"]["DeviceIndex"] == 0]
    assert primary == [_PER_INTERFACE_MAX], (
        f"primary interface queue count read back {primary!r}, launched with {_PER_INTERFACE_MAX}"
    )

    # Queue counts are powers of 2, so the next count above the maximum is twice it.
    over = _PER_INTERFACE_MAX * 2
    got = _refusal(lambda: ec2.attach_network_interface(
        NetworkInterfaceId=eni_id, InstanceId=instance_id, DeviceIndex=1, EnaQueueCount=over))
    want = ("InvalidParameterValue",
            "The ENA queue count for an interface on network card 0 exceeds the maximum "
            f"allowed value of {_PER_INTERFACE_MAX}")
    assert got == want, f"attaching with {over} ENA queues answered {got!r}, expected {want!r}"

    odd = _PER_INTERFACE_MAX + 1
    got = _refusal(lambda: ec2.attach_network_interface(
        NetworkInterfaceId=eni_id, InstanceId=instance_id, DeviceIndex=1, EnaQueueCount=odd))
    want = ("InvalidParameterValue", "The ENA queue count specified must be a power of 2")
    assert got == want, f"attaching with {odd} ENA queues answered {got!r}, expected {want!r}"

    eni = ec2.describe_network_interfaces(NetworkInterfaceIds=[eni_id])["NetworkInterfaces"][0]
    assert eni["Status"] == "available" and "Attachment" not in eni, (
        f"the refused attach left the interface {eni['Status']!r} with {eni.get('Attachment')!r}"
    )

    attachment = ec2.attach_network_interface(
        NetworkInterfaceId=eni_id, InstanceId=instance_id, DeviceIndex=1,
        EnaQueueCount=_PER_INTERFACE_MAX)["AttachmentId"]
    assert attachment.startswith("eni-attach-"), f"attach returned id {attachment[:11]!r}..."

    def _secondary():
        nics = _instance(ec2, instance_id)["NetworkInterfaces"]
        return [(n["NetworkInterfaceId"] == eni_id, n["Attachment"]["Status"],
                 n["Attachment"].get("EnaQueueCount"))
                for n in nics if n["Attachment"]["DeviceIndex"] == 1]

    final = _until(_secondary, lambda s: len(s) == 1 and s[0][1] == "attached",
                   "the secondary attachment", wait_s)
    assert final == [(True, "attached", _PER_INTERFACE_MAX)], (
        f"device 1 read back as (ours, status, queues) {final!r}, expected "
        f"{[(True, 'attached', _PER_INTERFACE_MAX)]!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
