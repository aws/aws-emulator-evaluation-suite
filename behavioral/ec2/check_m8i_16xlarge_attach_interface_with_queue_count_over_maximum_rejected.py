"""m8i-16xlarge-attach-interface-with-queue-count-over-maximum-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "m8i-16xlarge-attach-interface-with-queue-count-over-maximum-rejected"
GROUP = "ena-queues"
SERVICES = ["ec2"]

_BOOT_TYPE = "m8i.large"
# large-instance: applied to a stopped instance that is never started at this size
_TARGET_TYPE = "m8i.16xlarge"
_PER_NIC_MAX = 64
_AMI_ALIAS = "resolve:ssm:/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"
_LIFECYCLE_S = 600.0


def _teardown(undo, *not_found: str):
    """Undo a create; any error but the resource's not-found codes propagates."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _rejection(call) -> tuple[str, str]:
    """Code and message of the error ``call`` raises; an accepted call fails the check."""
    try:
        reply = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the request should have been refused; it returned {reply!r}")


def _wait_for(ctx, probe, satisfied, budget_s: float, what: str):
    """Bounded poll of ``probe`` until ``satisfied``; the bound respects ctx.time_left()."""
    left = ctx.time_left()
    limit = budget_s if left is None else max(5.0, min(budget_s, left - 120.0))
    t_end = time.monotonic() + limit
    while True:
        seen = probe()
        if satisfied(seen):
            return seen
        if time.monotonic() > t_end:
            raise AssertionError(f"timed out waiting for {what}; saw {seen!r}")
        time.sleep(2)


def _read_instance(ec2, iid: str):
    try:
        found = ec2.describe_instances(InstanceIds=[iid])["Reservations"]
    except ClientError as exc:
        # A just-created instance id may not be readable yet.
        if exc.response["Error"]["Code"] == "InvalidInstanceID.NotFound":
            return None
        raise
    return found[0]["Instances"][0]


def _read_nic(ec2, nic_id: str) -> dict:
    return ec2.describe_network_interfaces(NetworkInterfaceIds=[nic_id])["NetworkInterfaces"][0]


def _terminate_and_wait(ec2, iid: str) -> None:
    ec2.terminate_instances(InstanceIds=[iid])
    t_end = time.monotonic() + _LIFECYCLE_S
    while True:
        inst = _read_instance(ec2, iid)
        if inst and inst["State"]["Name"] == "terminated":
            return
        if time.monotonic() > t_end:
            raise AssertionError(f"instance did not terminate within {_LIFECYCLE_S}s")
        time.sleep(2)


def _delete_nic_when_free(ec2, nic_id: str) -> None:
    """Delete the interface once the terminated instance has released it."""
    t_end = time.monotonic() + 300.0
    while _read_nic(ec2, nic_id)["Status"] != "available":
        if time.monotonic() > t_end:
            raise AssertionError("network interface was never released for deletion")
        time.sleep(2)
    ec2.delete_network_interface(NetworkInterfaceId=nic_id)


def _labels(rtype: str, label: str) -> dict:
    return {"ResourceType": rtype,
            "Tags": [{"Key": "sim2real", "Value": label}, {"Key": "Name", "Value": label}]}


@tags("axis:rejection", "cap:c1", "cap:c4", "cap:c5", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """AttachNetworkInterface to a stopped m8i.16xlarge refuses EnaQueueCount 65 and 128 with
    InvalidParameterValue and leaves the interface unattached; the same attach at 64 succeeds.

    Reference: https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/ena-queues.html
    """
    ec2 = ctx.client("ec2")
    label = ctx.unique_name("sim2real-enaattach-")

    per_type = {}
    for itype in (_BOOT_TYPE, _TARGET_TYPE):
        per_type[itype] = {o["Location"] for o in ec2.describe_instance_type_offerings(
            LocationType="availability-zone",
            Filters=[{"Name": "instance-type", "Values": [itype]}])["InstanceTypeOfferings"]}
    available = {z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]}])["AvailabilityZones"]}
    zones = sorted(available & per_type[_BOOT_TYPE] & per_type[_TARGET_TYPE])
    assert zones, f"no available zone offers {_BOOT_TYPE} and {_TARGET_TYPE}: {per_type!r}"

    vpc = ec2.create_vpc(CidrBlock="10.91.0.0/24",
                         TagSpecifications=[_labels("vpc", label)])["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_vpc(VpcId=vpc), "InvalidVpcID.NotFound"))
    subnet = ec2.create_subnet(VpcId=vpc, CidrBlock="10.91.0.0/26", AvailabilityZone=zones[0],
                               TagSpecifications=[_labels("subnet", label)])["Subnet"]["SubnetId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_subnet(SubnetId=subnet),
                             "InvalidSubnetID.NotFound"))
    extra = ec2.create_network_interface(
        SubnetId=subnet, Description=label,
        TagSpecifications=[_labels("network-interface", label)])["NetworkInterface"]
    extra_id = extra["NetworkInterfaceId"]
    ctx.on_cleanup(_teardown(lambda: _delete_nic_when_free(ec2, extra_id),
                             "InvalidNetworkInterfaceID.NotFound"))

    booted = ec2.run_instances(
        ImageId=_AMI_ALIAS, InstanceType=_BOOT_TYPE, MinCount=1, MaxCount=1, SubnetId=subnet,
        TagSpecifications=[_labels(t, label) for t in ("instance", "volume", "network-interface")])
    iid = booted["Instances"][0]["InstanceId"]
    ctx.on_cleanup(_teardown(lambda: _terminate_and_wait(ec2, iid), "InvalidInstanceID.NotFound"))

    _wait_for(ctx, lambda: _read_instance(ec2, iid),
              lambda i: bool(i) and i["State"]["Name"] == "running", _LIFECYCLE_S, "running")
    ec2.stop_instances(InstanceIds=[iid])
    _wait_for(ctx, lambda: _read_instance(ec2, iid),
              lambda i: bool(i) and i["State"]["Name"] == "stopped", _LIFECYCLE_S, "stopped")
    ec2.modify_instance_attribute(InstanceId=iid, InstanceType={"Value": _TARGET_TYPE})
    _wait_for(ctx, lambda: _read_instance(ec2, iid)["InstanceType"],
              lambda t: t == _TARGET_TYPE, 180.0, f"type {_TARGET_TYPE}")

    def attach(count: int):
        return ec2.attach_network_interface(
            NetworkInterfaceId=extra_id, InstanceId=iid, DeviceIndex=1, EnaQueueCount=count)

    one_more = _PER_NIC_MAX + 1
    first = _rejection(lambda: attach(one_more))
    assert first == ("InvalidParameterValue",
                     "The ENA queue count specified must be a power of 2"), (
        f"attaching with {one_more} queues answered {first!r}")
    twice = _PER_NIC_MAX * 2
    second = _rejection(lambda: attach(twice))
    assert second == ("InvalidParameterValue",
                      "The ENA queue count for an interface on network card 0 exceeds the "
                      f"maximum allowed value of {_PER_NIC_MAX}"), (
        f"attaching with {twice} queues answered {second!r}")
    idle = _read_nic(ec2, extra_id)
    assert idle["Status"] == "available" and "Attachment" not in idle, (
        f"after two refused attaches the interface is {idle['Status']!r} "
        f"with attachment {idle.get('Attachment')!r}")

    attach(_PER_NIC_MAX)
    inst = _wait_for(
        ctx, lambda: _read_instance(ec2, iid),
        lambda i: any(n["NetworkInterfaceId"] == extra_id
                      and n["Attachment"].get("EnaQueueCount") is not None
                      for n in i["NetworkInterfaces"]),
        180.0, "the attached interface and its queue count to appear on the instance")
    mine = next(n for n in inst["NetworkInterfaces"] if n["NetworkInterfaceId"] == extra_id)
    assert mine["Attachment"]["DeviceIndex"] == 1, (
        f"the interface landed at device index {mine['Attachment']['DeviceIndex']!r}, not 1")
    assert mine["Attachment"].get("EnaQueueCount") == _PER_NIC_MAX, (
        f"the attachment reports EnaQueueCount {mine['Attachment'].get('EnaQueueCount')!r}, "
        f"expected {_PER_NIC_MAX}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
