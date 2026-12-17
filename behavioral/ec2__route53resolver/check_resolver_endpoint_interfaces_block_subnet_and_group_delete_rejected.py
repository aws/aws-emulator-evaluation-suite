"""resolver-endpoint-interfaces-block-subnet-and-group-delete-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "resolver-endpoint-interfaces-block-subnet-and-group-delete-rejected"
GROUP = "resolver-endpoints"
SERVICES = ["ec2", "route53resolver"]

_OPERATIONAL_BUDGET_S = 600.0  # an inbound endpoint provisions its interfaces in a few minutes
_GONE_BUDGET_S = 600.0  # the endpoint and its interfaces take minutes to go after the delete


def _guarded(undo, *gone_codes: str):
    """A cleanup that runs ``undo`` and treats only the resource's not-found codes as done."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the ClientError ``fn`` raises; a success raises naming its answer."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded with {answer!r}")


def _tags(kind: str, ctx) -> list[dict]:
    return [{"ResourceType": kind, "Tags": [
        {"Key": "Name", "Value": ctx.unique_name("sim2real-xsvc-")},
        {"Key": "sim2real", "Value": CHECK}]}]


def _interfaces_in(ec2, vpc_id: str) -> list[dict]:
    pages = ec2.get_paginator("describe_network_interfaces").paginate(
        Filters=[{"Name": "vpc-id", "Values": [vpc_id]}]
    )
    return [eni for page in pages for eni in page["NetworkInterfaces"]]


def _wait_status(r53r, endpoint_id: str, want: str, budget_s: float) -> dict:
    deadline = time.monotonic() + budget_s
    while True:
        ep = r53r.get_resolver_endpoint(ResolverEndpointId=endpoint_id)["ResolverEndpoint"]
        if ep["Status"] == want:
            return ep
        if ep["Status"] in ("ACTION_NEEDED", "AUTO_RECOVERING"):
            raise AssertionError(f"the endpoint reached {ep['Status']!r}: {ep.get('StatusMessage')!r}")
        if time.monotonic() > deadline:
            raise AssertionError(f"the endpoint is still {ep['Status']!r} after {budget_s}s")
        time.sleep(2)


def _remove_endpoint(r53r, ec2, endpoint_id: str, vpc_id: str) -> None:
    """Delete the endpoint, then wait until it and every interface it held in the VPC are gone."""
    try:
        r53r.delete_resolver_endpoint(ResolverEndpointId=endpoint_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    deadline = time.monotonic() + _GONE_BUDGET_S
    while True:
        try:
            r53r.get_resolver_endpoint(ResolverEndpointId=endpoint_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
            if not _interfaces_in(ec2, vpc_id):
                return
        if time.monotonic() > deadline:
            raise AssertionError(f"the endpoint or its interfaces remain after {_GONE_BUDGET_S}s")
        time.sleep(2)


def _until_not_found(read, code: str, budget_s: float) -> None:
    """Poll ``read`` until it raises ``code``; any other error raises at once."""
    deadline = time.monotonic() + budget_s
    while True:
        try:
            answer = read()
        except ClientError as exc:
            if exc.response["Error"]["Code"] == code:
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"still readable {budget_s}s after its delete: {answer!r}")
        time.sleep(2)


def _zones(ec2) -> list[str]:
    listed = ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]},
                 {"Name": "zone-type", "Values": ["availability-zone"]}]
    )["AvailabilityZones"]
    return sorted(z["ZoneName"] for z in listed)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """An inbound Resolver endpoint's addresses are EC2 interfaces in its subnets and group, so
    EC2 refuses DeleteSubnet and DeleteSecurityGroup with DependencyViolation until it is deleted.
    """
    ec2 = ctx.client("ec2")
    r53r = ctx.client("route53resolver")

    zones = _zones(ec2)
    assert len(zones) >= 2, f"the region offers fewer than two available zones: {zones!r}"

    vpc_id = ec2.create_vpc(CidrBlock="10.87.0.0/16", TagSpecifications=_tags("vpc", ctx))["Vpc"]["VpcId"]
    assert re.fullmatch(r"vpc-[0-9a-f]{8,17}", vpc_id), f"CreateVpc returned VpcId {vpc_id!r}"
    ctx.on_cleanup(_guarded(lambda: ec2.delete_vpc(VpcId=vpc_id), "InvalidVpcID.NotFound"))

    subnets = []
    for index, zone in enumerate(zones[:2]):
        subnet_id = ec2.create_subnet(
            VpcId=vpc_id, CidrBlock=f"10.87.{index}.0/24", AvailabilityZone=zone,
            TagSpecifications=_tags("subnet", ctx),
        )["Subnet"]["SubnetId"]
        assert re.fullmatch(r"subnet-[0-9a-f]{8,17}", subnet_id), (
            f"CreateSubnet returned SubnetId {subnet_id!r}"
        )
        ctx.on_cleanup(_guarded(lambda s=subnet_id: ec2.delete_subnet(SubnetId=s),
                                "InvalidSubnetID.NotFound"))
        subnets.append(subnet_id)
    assert len(set(subnets)) == 2, f"the two CreateSubnet calls returned {len(set(subnets))} distinct id(s)"

    group_id = ec2.create_security_group(
        GroupName=ctx.unique_name("sim2real-xsvc-sg-"), Description="sim2real resolver endpoint",
        VpcId=vpc_id, TagSpecifications=_tags("security-group", ctx),
    )["GroupId"]
    assert re.fullmatch(r"sg-[0-9a-f]{8,17}", group_id), f"CreateSecurityGroup returned GroupId {group_id!r}"
    ctx.on_cleanup(_guarded(lambda: ec2.delete_security_group(GroupId=group_id),
                            "InvalidGroup.NotFound"))

    endpoint_id = r53r.create_resolver_endpoint(
        CreatorRequestId=ctx.unique_name("sim2real-xsvc-req-"),
        Name=ctx.unique_name("sim2real-xsvc-rslvr-"),
        SecurityGroupIds=[group_id],
        Direction="INBOUND",
        IpAddresses=[{"SubnetId": s} for s in subnets],
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["ResolverEndpoint"]["Id"]
    assert re.fullmatch(r"rslvr-in-[0-9a-f]{17}", endpoint_id), (
        f"CreateResolverEndpoint returned Id {endpoint_id!r}"
    )
    ctx.on_cleanup(lambda: _remove_endpoint(r53r, ec2, endpoint_id, vpc_id))

    endpoint = _wait_status(r53r, endpoint_id, "OPERATIONAL", _OPERATIONAL_BUDGET_S)
    assert endpoint["IpAddressCount"] == 2, f"the endpoint holds {endpoint['IpAddressCount']!r} IPs"
    addresses = r53r.list_resolver_endpoint_ip_addresses(ResolverEndpointId=endpoint_id)["IpAddresses"]
    by_resolver = sorted((a["SubnetId"], a["Ip"]) for a in addresses)

    held = _interfaces_in(ec2, vpc_id)
    by_ec2 = sorted((eni["SubnetId"], eni["PrivateIpAddress"]) for eni in held)
    assert by_ec2 == by_resolver, (
        f"EC2 interfaces in the VPC {by_ec2!r} differ from the endpoint's addresses {by_resolver!r}"
    )
    groups = sorted({g["GroupId"] for eni in held for g in eni["Groups"]})
    assert groups == [group_id], f"the endpoint interfaces carry groups {groups!r}"

    code, message = _refusal(lambda: ec2.delete_security_group(GroupId=group_id))
    assert code == "DependencyViolation", f"deleting the endpoint's group gave {code!r}: {message!r}"
    assert message == f"resource {group_id} has a dependent object", (
        f"unexpected DependencyViolation message for the group: {message!r}"
    )
    code, message = _refusal(lambda: ec2.delete_subnet(SubnetId=subnets[0]))
    assert code == "DependencyViolation", f"deleting the endpoint's subnet gave {code!r}: {message!r}"
    assert message == f"The subnet '{subnets[0]}' has dependencies and cannot be deleted.", (
        f"unexpected DependencyViolation message for the subnet: {message!r}"
    )
    still = ec2.describe_security_groups(GroupIds=[group_id])["SecurityGroups"]
    assert [g["GroupId"] for g in still] == [group_id], f"the refused group delete left {still!r}"
    kept = ec2.describe_subnets(SubnetIds=[subnets[0]])["Subnets"]
    assert [s["SubnetId"] for s in kept] == [subnets[0]], f"the refused subnet delete left {kept!r}"

    _remove_endpoint(r53r, ec2, endpoint_id, vpc_id)

    ec2.delete_security_group(GroupId=group_id)
    ec2.delete_subnet(SubnetId=subnets[0])
    _until_not_found(lambda: ec2.describe_security_groups(GroupIds=[group_id]),
                     "InvalidGroup.NotFound", 60.0)
    _until_not_found(lambda: ec2.describe_subnets(SubnetIds=[subnets[0]]),
                     "InvalidSubnetID.NotFound", 60.0)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
