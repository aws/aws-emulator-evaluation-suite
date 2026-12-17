"""m8i-8xlarge-attach-interface-ena-queue-count-above-thirty-two-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "m8i-8xlarge-attach-interface-ena-queue-count-above-thirty-two-rejected"
GROUP = "ena-queues"
SERVICES = ["ec2"]

# large-instance: the per-interface ENA queue maximum under test is this size's own value
_TYPE = "m8i.8xlarge"
_PER_INTERFACE_MAX = 32


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; a success raises, naming what came back."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _spec(kind: str, label: str) -> list[dict]:
    return [{"ResourceType": kind, "Tags": [{"Key": "sim2real", "Value": label}]}]


def _offering_zone(ec2) -> str:
    """The first available zone here that offers the instance type."""
    offers = ec2.describe_instance_type_offerings(
        LocationType="availability-zone",
        Filters=[{"Name": "instance-type", "Values": [_TYPE]}],
    )["InstanceTypeOfferings"]
    offered = {o["Location"] for o in offers}
    zones = ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]}])["AvailabilityZones"]
    usable = sorted(z["ZoneName"] for z in zones if z["ZoneName"] in offered)
    assert usable, f"no available zone offers {_TYPE}; offered in {sorted(offered)!r}"
    return usable[0]


def _image(ec2, arch: str) -> str:
    found = ec2.describe_images(
        Owners=["amazon"],
        Filters=[{"Name": "name", "Values": [f"al2023-ami-2023.*-kernel-6.1-{arch}"]},
                 {"Name": "state", "Values": ["available"]}],
    )["Images"]
    assert found, f"Amazon Linux 2023 for {arch} is not published here"
    return sorted(found, key=lambda i: i["CreationDate"])[-1]["ImageId"]


def _describe(ec2, iid: str) -> dict | None:
    """The instance, or None while a fresh id is not yet readable."""
    try:
        rows = ec2.describe_instances(InstanceIds=[iid])["Reservations"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "InvalidInstanceID.NotFound":
            return None
        raise
    return rows[0]["Instances"][0] if rows else None


def _await_state(ec2, iid: str, state: str, budget_s: float) -> dict:
    deadline = time.monotonic() + budget_s
    while True:
        inst = _describe(ec2, iid)
        if inst is not None and inst["State"]["Name"] == state:
            return inst
        if time.monotonic() > deadline:
            seen = inst["State"]["Name"] if inst else "unreadable"
            raise AssertionError(f"instance did not reach {state} in {budget_s}s; last {seen!r}")
        time.sleep(2)


def _end_instance(ec2, iid: str) -> None:
    """Terminate and wait for terminated, which detaches the secondary interface."""
    ec2.terminate_instances(InstanceIds=[iid])
    _await_state(ec2, iid, "terminated", 420.0)


def _drop_interface(ec2, eni: str) -> None:
    """Delete the interface once nothing holds it."""
    deadline = time.monotonic() + 180.0
    while True:
        status = ec2.describe_network_interfaces(
            NetworkInterfaceIds=[eni])["NetworkInterfaces"][0]["Status"]
        if status == "available":
            ec2.delete_network_interface(NetworkInterfaceId=eni)
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"interface still {status!r} after 180s")
        time.sleep(2)


def _attachment(ec2, eni: str, budget_s: float = 120.0) -> dict:
    """The interface's attachment once it reads attached."""
    deadline = time.monotonic() + budget_s
    while True:
        att = ec2.describe_network_interfaces(
            NetworkInterfaceIds=[eni])["NetworkInterfaces"][0].get("Attachment", {})
        if att.get("Status") == "attached":
            return att
        if time.monotonic() > deadline:
            raise AssertionError(f"interface attachment not attached after {budget_s}s: {att!r}")
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "cap:c5", "concern:negative-classes",
      "concern:representation", "plane:control")
def run(ctx) -> None:
    """Attaching an interface to a running m8i.8xlarge takes at most 32 ENA queues: 64 is refused
    with the per-interface maximum and leaves the interface unattached, and 32 then attaches.

    Reference: https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/ena-queues.html
    """
    ec2 = ctx.client("ec2")
    label = ctx.unique_name("sim2real-enaattach-")

    described = ec2.describe_instance_types(InstanceTypes=[_TYPE])["InstanceTypes"][0]
    per_interface = described["NetworkInfo"]["NetworkCards"][0]["MaximumEnaQueueCountPerInterface"]
    assert per_interface == _PER_INTERFACE_MAX, (
        f"{_TYPE} publishes {per_interface!r} ENA queues per interface, expected {_PER_INTERFACE_MAX}"
    )
    zone = _offering_zone(ec2)
    ami = _image(ec2, described["ProcessorInfo"]["SupportedArchitectures"][0])

    vpc_id = ec2.create_vpc(CidrBlock="10.91.0.0/16",
                            TagSpecifications=_spec("vpc", label))["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_vpc(VpcId=vpc_id), "InvalidVpcID.NotFound"))
    subnet_id = ec2.create_subnet(
        VpcId=vpc_id, CidrBlock="10.91.4.0/24", AvailabilityZone=zone,
        TagSpecifications=_spec("subnet", label),
    )["Subnet"]["SubnetId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_subnet(SubnetId=subnet_id),
                             "InvalidSubnetID.NotFound"))

    eni = ec2.create_network_interface(
        SubnetId=subnet_id, TagSpecifications=_spec("network-interface", label),
    )["NetworkInterface"]["NetworkInterfaceId"]
    ctx.on_cleanup(_teardown(lambda e=eni: _drop_interface(ec2, e),
                             "InvalidNetworkInterfaceID.NotFound"))

    launched = ec2.run_instances(
        ImageId=ami, InstanceType=_TYPE, MinCount=1, MaxCount=1, SubnetId=subnet_id,
        TagSpecifications=_spec("instance", label) + _spec("volume", label),
    )["Instances"][0]["InstanceId"]
    ctx.on_cleanup(_teardown(lambda i=launched: _end_instance(ec2, i),
                             "InvalidInstanceID.NotFound"))
    _await_state(ec2, launched, "running", 600.0)

    # the count must be a power of 2, so the next count the parameter admits is double the maximum
    over = _PER_INTERFACE_MAX * 2
    got = _refusal(lambda: ec2.attach_network_interface(
        NetworkInterfaceId=eni, InstanceId=launched, DeviceIndex=1, EnaQueueCount=over))
    want = (
        "InvalidParameterValue",
        f"The ENA queue count for an interface on network card 0 exceeds the maximum allowed "
        f"value of {_PER_INTERFACE_MAX}",
    )
    assert got == want, f"attaching with {over} ENA queues gave {got!r}, expected {want!r}"
    after_refusal = ec2.describe_network_interfaces(NetworkInterfaceIds=[eni])["NetworkInterfaces"][0]
    assert after_refusal["Status"] == "available" and "Attachment" not in after_refusal, (
        f"after the refused attach the interface is {after_refusal['Status']!r} "
        f"with attachment {after_refusal.get('Attachment')!r}"
    )

    ec2.attach_network_interface(
        NetworkInterfaceId=eni, InstanceId=launched, DeviceIndex=1,
        EnaQueueCount=_PER_INTERFACE_MAX)
    attached = _attachment(ec2, eni)
    assert (attached["InstanceId"], attached["DeviceIndex"], attached.get("EnaQueueCount")) == (
        launched, 1, _PER_INTERFACE_MAX
    ), (
        f"attachment reads device {attached.get('DeviceIndex')!r} with "
        f"{attached.get('EnaQueueCount')!r} queues, on the launched instance: "
        f"{attached.get('InstanceId') == launched}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
