"""network-insights-path-describe-returns-each-member-the-create-set."""
from __future__ import annotations

import re
import time
from datetime import datetime, timezone

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "network-insights-path-describe-returns-each-member-the-create-set"
GROUP = "reachability"
SERVICES = ["ec2"]

_CLIENT_IP = "198.51.100.23"


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _tagged(kind: str, name: str) -> list[dict]:
    return [{"ResourceType": kind, "Tags": [{"Key": "sim2real", "Value": name},
                                             {"Key": "Name", "Value": name}]}]


def _read_path(ec2, path_id: str) -> dict:
    """The one path DescribeNetworkInsightsPaths returns for ``path_id``, polled until it lists."""
    deadline = time.monotonic() + 60
    while True:
        try:
            found = ec2.describe_network_insights_paths(NetworkInsightsPathIds=[path_id])[
                "NetworkInsightsPaths"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidNetworkInsightsPathId.NotFound":
                raise
            found = []
        if found:
            assert len(found) == 1, f"one id described {len(found)} paths"
            return found[0]
        if time.monotonic() > deadline:
            raise AssertionError("the created network insights path never appeared in its describe")
        time.sleep(2)


def _assert_identity(seen: dict, path_id: str, arn_prefix: str, name: str) -> None:
    """The described path carries its own ARN, a creation time from this run and the tags it was created with."""
    arn = seen.get("NetworkInsightsPathArn") or ""
    assert re.fullmatch(arn_prefix + re.escape(f"network-insights-path/{path_id}"), arn), (
        f"NetworkInsightsPathArn {arn!r} does not name path {path_id!r}"
    )
    created = seen.get("CreatedDate")
    assert isinstance(created, datetime), f"CreatedDate read back {created!r}"
    age = abs((datetime.now(timezone.utc) - created).total_seconds())
    assert age < 3600, f"CreatedDate {created.isoformat()} is {age:.0f} s from now"
    got = {(t["Key"], t["Value"]) for t in seen.get("Tags") or []}
    assert got == {("sim2real", name), ("Name", name)}, f"path {path_id!r} tags read back {sorted(got)!r}"


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """DescribeNetworkInsightsPaths returns every member CreateNetworkInsightsPath set, with the value
    it was given, and the path's ARN, creation time and tags, on a path of addresses and port (also
    mirrored as its filters) and on a path of source and destination filters.
    """
    ec2 = ctx.client("ec2")
    name = ctx.unique_name("sim2real-nip-")

    vpc_id = ec2.create_vpc(CidrBlock="10.62.0.0/16", TagSpecifications=_tagged("vpc", name))[
        "Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_vpc(VpcId=vpc_id), "InvalidVpcID.NotFound"))
    assert re.fullmatch(r"vpc-[0-9a-f]{8,17}", vpc_id), f"VPC id shape: {vpc_id!r}"

    zones = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]},
                 {"Name": "zone-type", "Values": ["availability-zone"]}])["AvailabilityZones"])
    assert zones, "the Region lists no available Availability Zone"
    subnet_id = ec2.create_subnet(
        VpcId=vpc_id, CidrBlock="10.62.1.0/24", AvailabilityZone=zones[0],
        TagSpecifications=_tagged("subnet", name),
    )["Subnet"]["SubnetId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_subnet(SubnetId=subnet_id), "InvalidSubnetID.NotFound"))
    assert re.fullmatch(r"subnet-[0-9a-f]{8,17}", subnet_id), f"subnet id shape: {subnet_id!r}"

    igw_id = ec2.create_internet_gateway(TagSpecifications=_tagged("internet-gateway", name))[
        "InternetGateway"]["InternetGatewayId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_internet_gateway(InternetGatewayId=igw_id),
                             "InvalidInternetGatewayID.NotFound"))
    assert re.fullmatch(r"igw-[0-9a-f]{8,17}", igw_id), f"internet gateway id shape: {igw_id!r}"
    ec2.attach_internet_gateway(InternetGatewayId=igw_id, VpcId=vpc_id)
    ctx.on_cleanup(_teardown(
        lambda: ec2.detach_internet_gateway(InternetGatewayId=igw_id, VpcId=vpc_id),
        "Gateway.NotAttached", "InvalidInternetGatewayID.NotFound"))

    eni = ec2.create_network_interface(
        SubnetId=subnet_id, Description=name, TagSpecifications=_tagged("network-interface", name),
    )["NetworkInterface"]
    eni_id = eni["NetworkInterfaceId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_network_interface(NetworkInterfaceId=eni_id),
                             "InvalidNetworkInterfaceID.NotFound"))
    assert re.fullmatch(r"eni-[0-9a-f]{8,17}", eni_id), f"network interface id shape: {eni_id!r}"
    eni_ip = eni["PrivateIpAddress"]
    assert re.fullmatch(r"10\.62\.1\.\d{1,3}", eni_ip), f"ENI private address {eni_ip!r} is outside its subnet"

    direct = ec2.create_network_insights_path(
        Source=igw_id, Destination=eni_id, SourceIp=_CLIENT_IP, DestinationIp=eni_ip,
        DestinationPort=443, Protocol="tcp", TagSpecifications=_tagged("network-insights-path", name),
    )["NetworkInsightsPath"]
    direct_id = direct["NetworkInsightsPathId"]
    ctx.on_cleanup(_teardown(
        lambda: ec2.delete_network_insights_path(NetworkInsightsPathId=direct_id),
        "InvalidNetworkInsightsPathId.NotFound"))
    assert re.fullmatch(r"nip-[0-9a-f]{8,17}", direct_id), f"path id shape: {direct_id!r}"

    filtered = ec2.create_network_insights_path(
        Source=igw_id, Destination=eni_id, Protocol="udp",
        FilterAtSource={"SourceAddress": _CLIENT_IP,
                        "SourcePortRange": {"FromPort": 1024, "ToPort": 65535},
                        "DestinationPortRange": {"FromPort": 53, "ToPort": 53}},
        FilterAtDestination={"DestinationAddress": eni_ip,
                             "DestinationPortRange": {"FromPort": 53, "ToPort": 53}},
        TagSpecifications=_tagged("network-insights-path", name),
    )["NetworkInsightsPath"]
    filtered_id = filtered["NetworkInsightsPathId"]
    ctx.on_cleanup(_teardown(
        lambda: ec2.delete_network_insights_path(NetworkInsightsPathId=filtered_id),
        "InvalidNetworkInsightsPathId.NotFound"))
    assert re.fullmatch(r"nip-[0-9a-f]{8,17}", filtered_id), f"path id shape: {filtered_id!r}"
    assert filtered_id != direct_id, "two creates returned the same path id"

    seen = _read_path(ec2, direct_id)
    want = {"Source": igw_id, "Destination": eni_id, "SourceIp": _CLIENT_IP,
            "DestinationIp": eni_ip, "DestinationPort": 443, "Protocol": "tcp"}
    got = {k: seen.get(k) for k in want}
    assert got == want, f"direct path described as {got!r}, created with {want!r}"
    arn_prefix = f"arn:[^:]+:ec2:{re.escape(ctx.region)}:{ctx.account}:"
    assert re.fullmatch(arn_prefix + re.escape(f"internet-gateway/{igw_id}"), seen.get("SourceArn") or ""), (
        f"SourceArn {seen.get('SourceArn')!r} does not name the source gateway"
    )
    assert re.fullmatch(arn_prefix + re.escape(f"network-interface/{eni_id}"),
                        seen.get("DestinationArn") or ""), (
        f"DestinationArn {seen.get('DestinationArn')!r} does not name the destination interface"
    )
    assert seen.get("FilterAtSource") == {
        "SourceAddress": _CLIENT_IP, "DestinationPortRange": {"FromPort": 443, "ToPort": 443},
    }, f"SourceIp and DestinationPort are not mirrored in FilterAtSource: {seen.get('FilterAtSource')!r}"
    assert seen.get("FilterAtDestination") == {"DestinationAddress": eni_ip}, (
        f"DestinationIp is not mirrored in FilterAtDestination: {seen.get('FilterAtDestination')!r}"
    )
    _assert_identity(seen, direct_id, arn_prefix, name)

    seen = _read_path(ec2, filtered_id)
    got = {k: seen.get(k) for k in ("Source", "Destination", "Protocol")}
    assert got == {"Source": igw_id, "Destination": eni_id, "Protocol": "udp"}, (
        f"filtered path endpoints described as {got!r}"
    )
    _assert_identity(seen, filtered_id, arn_prefix, name)
    at_src = seen.get("FilterAtSource") or {}
    assert at_src.get("SourceAddress") == _CLIENT_IP, f"FilterAtSource read back {at_src!r}"
    assert at_src.get("SourcePortRange") == {"FromPort": 1024, "ToPort": 65535}, (
        f"FilterAtSource.SourcePortRange read back {at_src.get('SourcePortRange')!r}"
    )
    assert at_src.get("DestinationPortRange") == {"FromPort": 53, "ToPort": 53}, (
        f"FilterAtSource.DestinationPortRange read back {at_src.get('DestinationPortRange')!r}"
    )
    at_dst = seen.get("FilterAtDestination") or {}
    assert at_dst.get("DestinationAddress") == eni_ip, f"FilterAtDestination read back {at_dst!r}"
    assert at_dst.get("DestinationPortRange") == {"FromPort": 53, "ToPort": 53}, (
        f"FilterAtDestination.DestinationPortRange read back {at_dst.get('DestinationPortRange')!r}"
    )

    deadline = time.monotonic() + 60
    while True:
        by_source = {
            p["NetworkInsightsPathId"]
            for page in ec2.get_paginator("describe_network_insights_paths").paginate(
                Filters=[{"Name": "source", "Values": [igw_id]}])
            for p in page["NetworkInsightsPaths"]
        }
        if by_source == {direct_id, filtered_id}:
            break
        if time.monotonic() > deadline:
            raise AssertionError(
                f"a source filter on the gateway listed {len(by_source)} path(s), expected the 2 created"
            )
        time.sleep(2)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
