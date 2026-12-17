"""ena-queue-count-above-m8id-12xlarge-interface-maximum-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "ena-queue-count-above-m8id-12xlarge-interface-maximum-rejected"
GROUP = "ena-queues"
SERVICES = ["ec2"]

# The instance runs only at the family's small size; the large size is set while it is stopped.
LAUNCH_TYPE = "m8id.large"
TARGET_TYPE = "m8id.12xlarge"  # large-instance: set only on a stopped instance, which never starts at this size
# Documented ENA queues per interface for m8id.12xlarge; queue counts are powers of 2.
MAX_PER_INTERFACE = 64
NEXT_POWER = 128
LAUNCH_QUEUES = 2
AMI_PARAMETER = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"


def _refusal(fn):
    """(code, message) of the ClientError ``fn`` raises; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the change to be refused, but it succeeded: {result!r}")


def _wait_state(ec2, instance_id, want, budget_s=600.0):
    """Poll until ``instance_id`` reads ``want``; a new id may read not-found until it propagates."""
    deadline = time.monotonic() + budget_s
    while True:
        try:
            found = ec2.describe_instances(InstanceIds=[instance_id])["Reservations"]
            state = found[0]["Instances"][0]["State"]["Name"] if found else "terminated"
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidInstanceID.NotFound":
                raise
            state = "terminated" if want == "terminated" else "not-yet-visible"
        if state == want:
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"instance still {state!r} after {budget_s}s, expected {want!r}")
        time.sleep(2)


def _terminate(ec2, instance_id):
    """Terminate ``instance_id`` and wait until it reads terminated; only not-found means gone."""
    try:
        ec2.terminate_instances(InstanceIds=[instance_id])
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "InvalidInstanceID.NotFound":
            return
        raise
    _wait_state(ec2, instance_id, "terminated")


def _subnets_offering_both(ec2, net):
    """The network's subnets, in zone order, whose zone is available and offers both types."""
    offered = None
    for itype in (LAUNCH_TYPE, TARGET_TYPE):
        zones = {
            o["Location"]
            for o in ec2.describe_instance_type_offerings(
                LocationType="availability-zone",
                Filters=[{"Name": "instance-type", "Values": [itype]}],
            )["InstanceTypeOfferings"]
        }
        offered = zones if offered is None else offered & zones
    usable = sorted(
        z["ZoneName"]
        for z in ec2.describe_availability_zones(
            Filters=[{"Name": "state", "Values": ["available"]}]
        )["AvailabilityZones"]
        if z["ZoneName"] in offered and z["ZoneName"] in net.subnets
    )
    assert usable, f"no available zone of the network offers both types: offered {sorted(offered)!r}"
    return [net.subnets[z] for z in usable]


def _launch(ctx, ec2, ami, net, name):
    """Launch one instance, trying the next offering zone when one has no capacity for the type."""
    tag_list = [{"Key": "Name", "Value": name}, {"Key": "sim2real", "Value": CHECK}]
    subnets = _subnets_offering_both(ec2, net)
    for subnet_id in subnets:
        try:
            launched = ec2.run_instances(
                ImageId=ami,
                InstanceType=LAUNCH_TYPE,
                MinCount=1,
                MaxCount=1,
                NetworkInterfaces=[
                    {
                        "DeviceIndex": 0,
                        "SubnetId": subnet_id,
                        "Groups": [net.security_group_id],
                        "AssociatePublicIpAddress": False,
                        "EnaQueueCount": LAUNCH_QUEUES,
                    }
                ],
                TagSpecifications=[
                    {"ResourceType": rt, "Tags": tag_list}
                    for rt in ("instance", "volume", "network-interface")
                ],
            )
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "InsufficientInstanceCapacity":
                continue
            raise
        instance_id = launched["Instances"][0]["InstanceId"]
        ctx.on_cleanup(lambda iid=instance_id: _terminate(ec2, iid))
        return instance_id
    raise AssertionError(f"no zone had capacity for {LAUNCH_TYPE} across {len(subnets)} subnet(s)")


def _primary_attachment(ec2, instance_id):
    instance = ec2.describe_instances(InstanceIds=[instance_id])["Reservations"][0]["Instances"][0]
    nics = instance["NetworkInterfaces"]
    assert len(nics) == 1, f"expected one network interface, got {len(nics)}"
    return instance["InstanceType"], nics[0]["NetworkInterfaceId"], nics[0]["Attachment"]


def _read_until(ec2, instance_id, settled, budget_s=120.0):
    """Poll the primary attachment until ``settled(type, attachment)``: a describe may trail a modify."""
    deadline = time.monotonic() + budget_s
    while True:
        read = _primary_attachment(ec2, instance_id)
        if settled(read[0], read[2]) or time.monotonic() > deadline:
            return read
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """On a stopped m8id.12xlarge, an interface takes 64 ENA queues, the per-interface maximum,
    and 128 is refused with InvalidParameterValue while the interface keeps 64.

    Reference: https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/ena-queues.html
    """
    ec2 = ctx.client("ec2")
    ami = ctx.client("ssm").get_parameter(Name=AMI_PARAMETER)["Parameter"]["Value"]
    net = ctx.network()
    instance_id = _launch(ctx, ec2, ami, net, ctx.unique_name("sim2real-ena-"))

    _wait_state(ec2, instance_id, "running")
    ec2.stop_instances(InstanceIds=[instance_id])
    _wait_state(ec2, instance_id, "stopped")

    ec2.modify_instance_attribute(InstanceId=instance_id, InstanceType={"Value": TARGET_TYPE})
    itype, eni_id, attachment = _read_until(ec2, instance_id, lambda t, a: t == TARGET_TYPE)
    assert itype == TARGET_TYPE, f"stopped instance reads type {itype!r}, expected {TARGET_TYPE!r}"

    ec2.modify_network_interface_attribute(
        NetworkInterfaceId=eni_id,
        Attachment={"AttachmentId": attachment["AttachmentId"], "EnaQueueCount": MAX_PER_INTERFACE},
    )
    _, _, at_max = _read_until(
        ec2, instance_id, lambda t, a: a.get("EnaQueueCount") == MAX_PER_INTERFACE
    )
    assert at_max.get("EnaQueueCount") == MAX_PER_INTERFACE, (
        f"after setting the maximum the interface reads {at_max.get('EnaQueueCount')!r}, "
        f"expected {MAX_PER_INTERFACE}"
    )

    got = _refusal(
        lambda: ec2.modify_network_interface_attribute(
            NetworkInterfaceId=eni_id,
            Attachment={"AttachmentId": attachment["AttachmentId"], "EnaQueueCount": NEXT_POWER},
        )
    )
    expected = (
        "InvalidParameterValue",
        "The ENA queue count for an interface on network card 0 exceeds the maximum "
        f"allowed value of {MAX_PER_INTERFACE}",
    )
    assert got == expected, f"over-maximum change answered {got!r}, expected {expected!r}"

    _, _, after = _primary_attachment(ec2, instance_id)
    assert after.get("EnaQueueCount") == MAX_PER_INTERFACE, (
        f"the refused change left the interface at {after.get('EnaQueueCount')!r}, "
        f"expected it to keep {MAX_PER_INTERFACE}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
