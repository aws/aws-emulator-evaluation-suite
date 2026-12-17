"""network-interface-connection-tracking-timeouts-persist-and-modify."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "network-interface-connection-tracking-timeouts-persist-and-modify"
GROUP = "network-interface"
SERVICES = ["ec2"]

_CREATED = {"TcpEstablishedTimeout": 7200, "UdpStreamTimeout": 120, "UdpTimeout": 45}


def _tag_spec(resource_type: str, name: str) -> list:
    return [{
        "ResourceType": resource_type,
        "Tags": [{"Key": "sim2real", "Value": CHECK}, {"Key": "Name", "Value": name}],
    }]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises, except on ``not_found``."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _delete_when_free(delete, attempts: int = 8) -> None:
    """Retry ``delete`` with backoff while a just-removed dependent still holds it."""
    pause = 1.0
    for attempt in range(attempts):
        try:
            delete()
            return
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "DependencyViolation" or attempt == attempts - 1:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 8.0)


def _tracking(ec2, eni_id: str) -> dict:
    interfaces = ec2.describe_network_interfaces(NetworkInterfaceIds=[eni_id])["NetworkInterfaces"]
    assert len(interfaces) == 1, f"DescribeNetworkInterfaces returned {len(interfaces)} interfaces"
    return interfaces[0].get("ConnectionTrackingConfiguration") or {}


def _until_tracking(ec2, eni_id: str, want: dict, budget_s: float) -> dict:
    """Read the interface's tracking timeouts until they equal ``want``; raise on timeout."""
    deadline = time.monotonic() + budget_s
    while True:
        seen = _tracking(ec2, eni_id)
        if seen == want:
            return seen
        if time.monotonic() > deadline:
            raise AssertionError(f"connection tracking stayed {seen!r}, expected {want!r}")
        time.sleep(2)


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Idle timeouts set at CreateNetworkInterface are stored on the interface, and a modify that
    names one timeout changes only that one while the other two keep their values.

    Reference: https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/security-group-connection-tracking.html
    """
    ec2 = ctx.client("ec2")
    name = ctx.unique_name("sim2real-enitrack")
    left = ctx.time_left()
    budget = 60.0 if left is None else max(5.0, min(60.0, left - 60))

    vpc_id = ec2.create_vpc(
        CidrBlock="10.62.0.0/16", TagSpecifications=_tag_spec("vpc", name)
    )["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(
        lambda: _delete_when_free(lambda: ec2.delete_vpc(VpcId=vpc_id)), "InvalidVpcID.NotFound"
    ))
    ec2.get_waiter("vpc_available").wait(
        VpcIds=[vpc_id], WaiterConfig={"Delay": 2, "MaxAttempts": 60}
    )
    zones = sorted(
        z["ZoneName"]
        for z in ec2.describe_availability_zones(
            Filters=[{"Name": "state", "Values": ["available"]},
                     {"Name": "zone-type", "Values": ["availability-zone"]}]
        )["AvailabilityZones"]
    )
    assert zones, "the region reported no available availability zone"
    subnet_id = ec2.create_subnet(
        VpcId=vpc_id, CidrBlock="10.62.4.0/24", AvailabilityZone=zones[0],
        TagSpecifications=_tag_spec("subnet", name),
    )["Subnet"]["SubnetId"]
    ctx.on_cleanup(_teardown(
        lambda: _delete_when_free(lambda: ec2.delete_subnet(SubnetId=subnet_id)),
        "InvalidSubnetID.NotFound",
    ))

    created = ec2.create_network_interface(
        SubnetId=subnet_id, Description=name,
        ConnectionTrackingSpecification=dict(_CREATED),
        TagSpecifications=_tag_spec("network-interface", name),
    )["NetworkInterface"]
    eni_id = created["NetworkInterfaceId"]
    ctx.on_cleanup(_teardown(
        lambda: ec2.delete_network_interface(NetworkInterfaceId=eni_id),
        "InvalidNetworkInterfaceID.NotFound",
    ))
    echoed = created.get("ConnectionTrackingConfiguration")
    assert echoed == _CREATED, (
        f"CreateNetworkInterface answered ConnectionTrackingConfiguration {echoed!r}, "
        f"expected {_CREATED!r}"
    )
    stored = _until_tracking(ec2, eni_id, _CREATED, budget)
    assert stored == _CREATED, f"the interface stores {stored!r}"

    ec2.modify_network_interface_attribute(
        NetworkInterfaceId=eni_id, ConnectionTrackingSpecification={"UdpTimeout": 60}
    )
    want = dict(_CREATED, UdpTimeout=60)
    modified = _until_tracking(ec2, eni_id, want, budget)
    assert modified["TcpEstablishedTimeout"] == _CREATED["TcpEstablishedTimeout"], (
        f"modifying UdpTimeout alone changed TcpEstablishedTimeout to "
        f"{modified['TcpEstablishedTimeout']!r}"
    )
    assert modified["UdpStreamTimeout"] == _CREATED["UdpStreamTimeout"], (
        f"modifying UdpTimeout alone changed UdpStreamTimeout to {modified['UdpStreamTimeout']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
