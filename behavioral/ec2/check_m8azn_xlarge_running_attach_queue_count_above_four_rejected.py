"""m8azn-xlarge-running-attach-queue-count-above-four-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "m8azn-xlarge-running-attach-queue-count-above-four-rejected"
GROUP = "ena-queues"
SERVICES = ["ec2"]

_TYPE = "m8azn.xlarge"
_QUEUE_CAP = 4
_IMAGE_PARAM = "resolve:ssm:/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"


def _teardown(undo, *not_found: str):
    """Wrap a delete so it raises on everything but its own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _code_and_message(call) -> tuple[str, str]:
    try:
        result = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"refusal expected, but the call succeeded with {result!r}")


def _cap(ctx, seconds: float) -> float:
    """A wait bound that never outlives the check's own remaining budget."""
    left = ctx.time_left()
    return seconds if left is None else max(5.0, min(seconds, left - 120.0))


def _instance_or_none(ec2, iid: str):
    try:
        res = ec2.describe_instances(InstanceIds=[iid])["Reservations"]
    except ClientError as exc:
        # Reads can briefly miss an instance RunInstances just returned.
        if exc.response["Error"]["Code"] == "InvalidInstanceID.NotFound":
            return None
        raise
    return res[0]["Instances"][0]


def _await(ctx, read, good, seconds: float, label: str):
    t_stop = time.monotonic() + _cap(ctx, seconds)
    while True:
        got = read()
        if good(got):
            return got
        if time.monotonic() > t_stop:
            raise AssertionError(f"gave up waiting for {label}; last read {got!r}")
        time.sleep(2)


def _end_instance(ec2, iid: str) -> None:
    ec2.terminate_instances(InstanceIds=[iid])
    t_stop = time.monotonic() + 600.0
    while (_instance_or_none(ec2, iid) or {"State": {"Name": None}})["State"]["Name"] != "terminated":
        if time.monotonic() > t_stop:
            raise AssertionError("instance did not reach terminated within 600s")
        time.sleep(2)


def _remove_interface(ec2, eni: str) -> None:
    """Wait for the interface to be free of the terminated instance, then delete it."""
    t_stop = time.monotonic() + 300.0
    while ec2.describe_network_interfaces(
            NetworkInterfaceIds=[eni])["NetworkInterfaces"][0]["Status"] != "available":
        if time.monotonic() > t_stop:
            raise AssertionError("interface never became available for deletion")
        time.sleep(2)
    ec2.delete_network_interface(NetworkInterfaceId=eni)


def _spec(kind: str, tag: str) -> dict:
    return {"ResourceType": kind, "Tags": [{"Key": "sim2real", "Value": tag},
                                           {"Key": "Name", "Value": tag}]}


@tags("axis:rejection", "cap:c1", "cap:c5", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A running m8azn.xlarge accepts a second interface attached with 4 ENA queues, its cap,
    but refuses 5 and 8 with InvalidParameterValue, leaving the interface detached.

    Reference: https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/ena-queues.html
    """
    ec2 = ctx.client("ec2")
    tag = ctx.unique_name("sim2real-azneni-")

    offering = {o["Location"] for o in ec2.describe_instance_type_offerings(
        LocationType="availability-zone",
        Filters=[{"Name": "instance-type", "Values": [_TYPE]}])["InstanceTypeOfferings"]}
    zones = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]}])["AvailabilityZones"]
        if z["ZoneName"] in offering)
    assert zones, f"no available zone offers {_TYPE}; offered in {sorted(offering)!r}"

    vpc = ec2.create_vpc(CidrBlock="10.83.0.0/24",
                         TagSpecifications=[_spec("vpc", tag)])["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_vpc(VpcId=vpc), "InvalidVpcID.NotFound"))
    subnet = ec2.create_subnet(VpcId=vpc, CidrBlock="10.83.0.0/26", AvailabilityZone=zones[0],
                               TagSpecifications=[_spec("subnet", tag)])["Subnet"]["SubnetId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_subnet(SubnetId=subnet),
                             "InvalidSubnetID.NotFound"))
    eni = ec2.create_network_interface(
        SubnetId=subnet, Description=tag,
        TagSpecifications=[_spec("network-interface", tag)])["NetworkInterface"]["NetworkInterfaceId"]
    ctx.on_cleanup(_teardown(lambda: _remove_interface(ec2, eni),
                             "InvalidNetworkInterfaceID.NotFound"))

    out = ec2.run_instances(
        ImageId=_IMAGE_PARAM, InstanceType=_TYPE, MinCount=1, MaxCount=1, SubnetId=subnet,
        TagSpecifications=[_spec(k, tag) for k in ("instance", "volume", "network-interface")])
    iid = out["Instances"][0]["InstanceId"]
    ctx.on_cleanup(_teardown(lambda: _end_instance(ec2, iid), "InvalidInstanceID.NotFound"))
    _await(ctx, lambda: _instance_or_none(ec2, iid),
           lambda i: bool(i) and i["State"]["Name"] == "running", 600.0, "running")

    def plug(queues: int):
        return ec2.attach_network_interface(
            NetworkInterfaceId=eni, InstanceId=iid, DeviceIndex=1, EnaQueueCount=queues)

    odd = _QUEUE_CAP + 1
    got = _code_and_message(lambda: plug(odd))
    assert got == ("InvalidParameterValue", "The ENA queue count specified must be a power of 2"), (
        f"attaching with {odd} queues answered {got!r}")
    big = _QUEUE_CAP * 2
    got = _code_and_message(lambda: plug(big))
    assert got == ("InvalidParameterValue",
                   "The ENA queue count for an interface on network card 0 exceeds the maximum "
                   f"allowed value of {_QUEUE_CAP}"), f"attaching with {big} queues answered {got!r}"
    loose = ec2.describe_network_interfaces(NetworkInterfaceIds=[eni])["NetworkInterfaces"][0]
    assert (loose["Status"], loose.get("Attachment")) == ("available", None), (
        f"refused attaches left the interface {loose['Status']!r}, {loose.get('Attachment')!r}")

    attachment_id = plug(_QUEUE_CAP)["AttachmentId"]
    nic = _await(
        ctx, lambda: ec2.describe_network_interfaces(NetworkInterfaceIds=[eni])["NetworkInterfaces"][0],
        lambda n: n.get("Attachment", {}).get("Status") == "attached", 180.0, "attached")
    assert nic["Attachment"]["AttachmentId"] == attachment_id, (
        "the interface reports a different attachment than the attach call returned")
    seen = _await(
        ctx, lambda: _instance_or_none(ec2, iid),
        lambda i: any(n["NetworkInterfaceId"] == eni for n in i["NetworkInterfaces"]),
        180.0, "the interface on the instance")
    on_instance = next(n for n in seen["NetworkInterfaces"] if n["NetworkInterfaceId"] == eni)
    assert on_instance["Attachment"].get("EnaQueueCount") == _QUEUE_CAP, (
        f"the instance reports {on_instance['Attachment'].get('EnaQueueCount')!r} queues on the "
        f"attached interface, expected {_QUEUE_CAP}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
