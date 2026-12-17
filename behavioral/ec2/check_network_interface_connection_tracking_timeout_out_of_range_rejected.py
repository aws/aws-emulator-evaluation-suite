"""network-interface-connection-tracking-timeout-out-of-range-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "network-interface-connection-tracking-timeout-out-of-range-rejected"
GROUP = "network-interface"
SERVICES = ["ec2"]

# Documented bounds: UdpTimeout 30..60 s, TcpEstablishedTimeout 60..432000 s.
_UDP_MIN, _UDP_MAX = 30, 60
_TCP_MIN, _TCP_MAX = 60, 432000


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


def _refusal(fn) -> tuple:
    """``(code, message)`` of the error ``fn`` raises; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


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


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A UDP timeout one past its 60 s maximum is refused at create and leaves no interface, and a
    TCP established timeout one under its 60 s minimum is refused at modify and changes nothing.

    Reference: https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/security-group-connection-tracking.html
    """
    ec2 = ctx.client("ec2")
    name = ctx.unique_name("sim2real-enibound")
    refused_name = f"{name}-refused"
    left = ctx.time_left()
    budget = 60.0 if left is None else max(5.0, min(60.0, left - 60))

    vpc_id = ec2.create_vpc(
        CidrBlock="10.63.0.0/16", TagSpecifications=_tag_spec("vpc", name)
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
        VpcId=vpc_id, CidrBlock="10.63.8.0/24", AvailabilityZone=zones[0],
        TagSpecifications=_tag_spec("subnet", name),
    )["Subnet"]["SubnetId"]
    ctx.on_cleanup(_teardown(
        lambda: _delete_when_free(lambda: ec2.delete_subnet(SubnetId=subnet_id)),
        "InvalidSubnetID.NotFound",
    ))

    over = _UDP_MAX + 1
    try:
        stray = ec2.create_network_interface(
            SubnetId=subnet_id, Description=refused_name,
            ConnectionTrackingSpecification={"UdpTimeout": over},
            TagSpecifications=_tag_spec("network-interface", refused_name),
        )["NetworkInterface"]
    except ClientError as exc:
        got = (exc.response["Error"]["Code"], exc.response["Error"]["Message"])
    else:
        stray_id = stray["NetworkInterfaceId"]
        ctx.on_cleanup(_teardown(
            lambda: ec2.delete_network_interface(NetworkInterfaceId=stray_id),
            "InvalidNetworkInterfaceID.NotFound",
        ))
        raise AssertionError(f"UdpTimeout {over} was accepted at create: {stray!r}")
    assert got == (
        "InvalidParameterValue",
        f"Value {over} for udp-timeout must be between {_UDP_MIN} and {_UDP_MAX}",
    ), f"CreateNetworkInterface with UdpTimeout {over} answered {got!r}"
    strays = ec2.describe_network_interfaces(
        Filters=[{"Name": "subnet-id", "Values": [subnet_id]}]
    )["NetworkInterfaces"]
    assert strays == [], f"the refused create left {len(strays)} interface(s) in the subnet"

    eni = ec2.create_network_interface(
        SubnetId=subnet_id, Description=name,
        ConnectionTrackingSpecification={"UdpTimeout": _UDP_MAX},
        TagSpecifications=_tag_spec("network-interface", name),
    )["NetworkInterface"]
    eni_id = eni["NetworkInterfaceId"]
    ctx.on_cleanup(_teardown(
        lambda: ec2.delete_network_interface(NetworkInterfaceId=eni_id),
        "InvalidNetworkInterfaceID.NotFound",
    ))
    accepted = eni.get("ConnectionTrackingConfiguration") or {}
    assert accepted.get("UdpTimeout") == _UDP_MAX, (
        f"UdpTimeout {_UDP_MAX}, the documented maximum, was stored as {accepted!r}"
    )
    baseline = _tracking(ec2, eni_id)
    assert baseline.get("UdpTimeout") == _UDP_MAX, f"the interface reads back {baseline!r}"

    under = _TCP_MIN - 1
    got = _refusal(lambda: ec2.modify_network_interface_attribute(
        NetworkInterfaceId=eni_id, ConnectionTrackingSpecification={"TcpEstablishedTimeout": under}
    ))
    assert got == (
        "InvalidParameterValue",
        f"Value {under} for tcp-established must be between {_TCP_MIN} and {_TCP_MAX}",
    ), f"ModifyNetworkInterfaceAttribute with TcpEstablishedTimeout {under} answered {got!r}"
    unchanged = _tracking(ec2, eni_id)
    assert unchanged == baseline, (
        f"the refused modify changed the timeouts from {baseline!r} to {unchanged!r}"
    )

    ec2.modify_network_interface_attribute(
        NetworkInterfaceId=eni_id,
        ConnectionTrackingSpecification={"TcpEstablishedTimeout": _TCP_MIN},
    )
    want = dict(baseline, TcpEstablishedTimeout=_TCP_MIN)
    _until_tracking(ec2, eni_id, want, budget)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
