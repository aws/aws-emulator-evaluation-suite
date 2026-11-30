"""asgeni-secondary-eni-round-trips-subnet-group-and-cidr-ip."""

from __future__ import annotations

import ipaddress
import json
import time

from behavioral_harness import tags

CHECK = "asgeni-secondary-eni-round-trips-subnet-group-and-cidr-ip"
GROUP = "representation"
SERVICES = ["ec2"]


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """An interface created from a real subnet and security group round-trips its declared and
    default state: placement, group membership, interface-type/SourceDestCheck/RequesterManaged
    defaults, an allocated private IP inside the subnet CIDR, and no Attachment while unattached.
    """
    ec2 = ctx.client("ec2")
    net = _vpc(ctx, "10.85.0.0/16")
    sub = _subnet(ctx, net, 1, [{"Key": "Purpose", "Value": "Customer-Secondary-ENI-Attachment"}])
    sg = _sg(ctx, net, [{"Key": "Purpose", "Value": "Customer-Secondary-ENI-Security"}])
    desc = "sim2real secondary eni"
    created = ec2.create_network_interface(
        SubnetId=sub, Groups=[sg], Description=desc,
        TagSpecifications=_spec(ctx, "network-interface", [{"Key": "Role", "Value": "secondary"}]),
    )["NetworkInterface"]
    eni_id = created["NetworkInterfaceId"]
    ctx.on_cleanup(lambda: _quiet(lambda: ec2.delete_network_interface(NetworkInterfaceId=eni_id)))

    got = _poll(lambda: ec2.describe_network_interfaces(
        NetworkInterfaceIds=[eni_id])["NetworkInterfaces"][0],
        lambda e: e["Status"] == "available", timeout_s=60.0,
        description=f"{eni_id} available")
    assert (got["SubnetId"], got["VpcId"], got["AvailabilityZone"]) == (
        sub, net["vpc"], net["az"]), (
        f"interface placement is {(got['SubnetId'], got['VpcId'], got['AvailabilityZone'])!r}"
    )
    assert [g["GroupId"] for g in got["Groups"]] == [sg], f"groups {got['Groups']!r}"
    assert got["Description"] == desc, f"description {got['Description']!r}"
    assert (got["InterfaceType"], got["SourceDestCheck"], got["RequesterManaged"]) == (
        "interface", True, False), (
        f"defaults {(got['InterfaceType'], got['SourceDestCheck'], got['RequesterManaged'])!r}, "
        f"expected ('interface', True, False)"
    )
    ip = got["PrivateIpAddress"]
    cidr = ec2.describe_subnets(SubnetIds=[sub])["Subnets"][0]["CidrBlock"]
    assert ipaddress.ip_address(ip) in ipaddress.ip_network(cidr), (
        f"private IP {ip!r} is not inside the subnet CIDR {cidr!r}"
    )
    primaries = [a for a in got["PrivateIpAddresses"] if a["Primary"]]
    assert [a["PrivateIpAddress"] for a in primaries] == [ip], (
        f"PrivateIpAddresses {got['PrivateIpAddresses']!r} should list {ip!r} as the one primary"
    )
    assert "Attachment" not in got, (
        f"a never-attached interface reports an Attachment {got.get('Attachment')!r}"
    )
    tagmap = {t["Key"]: t["Value"] for t in got["TagSet"]}
    assert tagmap.get("Role") == "secondary" and tagmap.get("sim2real") == CHECK, (
        f"TagSpecifications did not round-trip: {got['TagSet']!r}"
    )
    by_tag = [e["NetworkInterfaceId"] for e in ec2.describe_network_interfaces(Filters=[
        {"Name": "vpc-id", "Values": [net["vpc"]]},
        {"Name": "tag:Role", "Values": ["secondary"]}])["NetworkInterfaces"]]
    assert by_tag == [eni_id], f"tag:Role filter found {by_tag!r}"


def _poll(probe, predicate, *, timeout_s=120.0, interval_s=2.0, description="condition"):
    """Poll probe() until predicate(result) is truthy; return the final result (raises on timeout)."""
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if predicate(last):
            return last
        time.sleep(interval_s)
    raise AssertionError(f"{description} not met within {timeout_s}s. Last result: {last!r}")


def _error_code(fn) -> str:
    """The AWS error code fn() raises. Raises when the call SUCCEEDS: real AWS rejects it."""
    from botocore.exceptions import ClientError

    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"]
    raise AssertionError("the call succeeded; real AWS rejects it, so there is no error code")


def _code_or_ok(fn) -> str:
    """The AWS error code fn() raises, or "OK" when it succeeds -- for polling to a refusal."""
    from botocore.exceptions import ClientError

    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"]
    return "OK"


def _tags(ctx, extra=None) -> list[dict]:
    """The tags every EC2 resource here carries at create time."""
    return [{"Key": "sim2real", "Value": CHECK},
            {"Key": "Name", "Value": ctx.unique_name("sim2real-asgeni-")}] + list(extra or [])


def _spec(ctx, rtype: str, extra=None) -> list[dict]:
    return [{"ResourceType": rtype, "Tags": _tags(ctx, extra)}]


_ALREADY_GONE = {"NoSuchEntity", "InvalidGroup.NotFound", "InvalidSubnetID.NotFound",
                 "InvalidVpcID.NotFound", "InvalidNetworkInterfaceID.NotFound",
                 "InvalidLaunchTemplateName.NotFoundException", "InvalidLaunchTemplateId.NotFound"}


def _quiet(fn) -> None:
    """Run one teardown step; a resource already gone from the happy path is not a failure.

    A resource the check already deleted on its happy path answers not-found here; any other
    failure raises, so a leaked resource is never reported as clean.
    """
    from botocore.exceptions import ClientError

    try:
        fn()
    except ClientError as exc:
        if exc.response["Error"]["Code"] not in _ALREADY_GONE:
            raise RuntimeError(f"teardown step failed: {exc}") from exc
    except Exception as exc:  # noqa: BLE001 - a teardown must not mask the verdict
        raise RuntimeError(f"teardown step failed: {type(exc).__name__}: {exc}") from exc


def _vpc(ctx, cidr: str = "10.77.0.0/16") -> dict:
    """A tagged VPC whose delete is registered before anything placed in it."""
    ec2 = ctx.client("ec2")
    vpc = ec2.create_vpc(CidrBlock=cidr, TagSpecifications=_spec(ctx, "vpc"))["Vpc"]["VpcId"]
    ctx.on_cleanup(lambda: _quiet(lambda: ec2.delete_vpc(VpcId=vpc)))
    az = ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]},
                 {"Name": "zone-type", "Values": ["availability-zone"]}],
    )["AvailabilityZones"][0]["ZoneName"]
    return {"vpc": vpc, "az": az, "cidr": cidr}


def _subnet(ctx, net: dict, index: int, extra_tags=None) -> str:
    ec2 = ctx.client("ec2")
    base = net["cidr"].split(".")
    cidr = f"{base[0]}.{base[1]}.{index}.0/24"
    sub = ec2.create_subnet(VpcId=net["vpc"], CidrBlock=cidr, AvailabilityZone=net["az"],
                            TagSpecifications=_spec(ctx, "subnet", extra_tags))["Subnet"]["SubnetId"]
    ctx.on_cleanup(lambda: _quiet(lambda: ec2.delete_subnet(SubnetId=sub)))
    return sub


def _sg(ctx, net: dict, extra_tags=None) -> str:
    ec2 = ctx.client("ec2")
    sg = ec2.create_security_group(
        GroupName=ctx.unique_name("sim2real-asgeni-"), Description="sim2real asgeni probe",
        VpcId=net["vpc"], TagSpecifications=_spec(ctx, "security-group", extra_tags))["GroupId"]
    ctx.on_cleanup(lambda: _quiet(lambda: ec2.delete_security_group(GroupId=sg)))
    return sg


def _deleted_sg(ctx, net: dict) -> str:
    """A well-formed security-group id that EXISTED in this region and no longer does.

    Minted rather than typed: EC2 ids carry internal structure, so a hand-typed hex string can be
    refused as Malformed instead of NotFound -- a different claim.
    """
    ec2 = ctx.client("ec2")
    sg = ec2.create_security_group(
        GroupName=ctx.unique_name("sim2real-asgeni-gone-"), Description="sim2real asgeni gone",
        VpcId=net["vpc"], TagSpecifications=_spec(ctx, "security-group"))["GroupId"]
    ec2.delete_security_group(GroupId=sg)
    _poll(lambda: _code_or_ok(lambda: ec2.describe_security_groups(GroupIds=[sg])),
          lambda c: c != "OK", timeout_s=60.0, description=f"deleted group {sg} stops describing")
    return sg


def _deleted_subnet(ctx, net: dict, index: int) -> str:
    """A well-formed subnet id that EXISTED in this VPC and no longer does."""
    ec2 = ctx.client("ec2")
    base = net["cidr"].split(".")
    sub = ec2.create_subnet(VpcId=net["vpc"], CidrBlock=f"{base[0]}.{base[1]}.{index}.0/24",
                            TagSpecifications=_spec(ctx, "subnet"))["Subnet"]["SubnetId"]
    ec2.delete_subnet(SubnetId=sub)
    _poll(lambda: _code_or_ok(lambda: ec2.describe_subnets(SubnetIds=[sub])),
          lambda c: c != "OK", timeout_s=60.0, description=f"deleted subnet {sub} stops describing")
    return sub


def _vpc_enis(ctx, vpc: str) -> list[str]:
    resp = ctx.client("ec2").describe_network_interfaces(
        Filters=[{"Name": "vpc-id", "Values": [vpc]}])
    return sorted(e["NetworkInterfaceId"] for e in resp["NetworkInterfaces"])


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
