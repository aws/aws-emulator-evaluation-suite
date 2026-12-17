"""disassociate-endpoint-ip-not-held-rejected."""
from __future__ import annotations

import ipaddress
import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'disassociate-endpoint-ip-not-held-rejected'
GROUP = 'resolver-endpoints'
SERVICES = ['route53resolver']

_READY_CEILING_S = 600.0


def _refused(call) -> tuple[str, str]:
    """Code and message of the ClientError ``call`` raises; a success is itself a failure."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the request was expected to be refused, yet it returned {answer!r}")


def _budget(ctx, ceiling: float) -> float:
    left = ctx.time_left()
    return ceiling if left is None else max(10.0, min(ceiling, left - 90.0))


def _until(read, accept, budget_s: float, label: str):
    """Re-read every 2 s until ``accept`` holds for the value; raise once ``budget_s`` passes."""
    stop = time.monotonic() + budget_s
    while True:
        value = read()
        if accept(value):
            return value
        if time.monotonic() > stop:
            raise AssertionError(f"{label}: still {value!r} after {budget_s:.0f} s")
        time.sleep(2)


def _endpoint_status(r53r, endpoint_id: str) -> str:
    try:
        return r53r.get_resolver_endpoint(ResolverEndpointId=endpoint_id)["ResolverEndpoint"]["Status"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return "GONE"
        raise


def _held_addresses(r53r, endpoint_id: str) -> dict[str, tuple[str, str]]:
    """IpId -> (SubnetId, Ip) for every address the endpoint lists, across pages."""
    held: dict[str, tuple[str, str]] = {}
    pages = r53r.get_paginator("list_resolver_endpoint_ip_addresses").paginate(
        ResolverEndpointId=endpoint_id)
    for page in pages:
        for entry in page["IpAddresses"]:
            ip_id = entry.get("IpId")
            assert isinstance(ip_id, str) and re.fullmatch(r"rni-[0-9a-f]+", ip_id), (
                f"the endpoint lists address id {ip_id!r}")
            held[ip_id] = (entry["SubnetId"], entry["Ip"])
    return held


def _delete_endpoint(ctx, r53r, endpoint_id: str) -> None:
    try:
        r53r.delete_resolver_endpoint(ResolverEndpointId=endpoint_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    _until(lambda: _endpoint_status(r53r, endpoint_id), lambda s: s == "GONE",
           _budget(ctx, 600.0), "deleted endpoint")


def _delete_group(ec2, group_id: str) -> None:
    """Delete the security group, waiting out the endpoint interfaces that still hold it."""
    for attempt in range(10):
        try:
            ec2.delete_security_group(GroupId=group_id)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "InvalidGroup.NotFound":
                return
            if code != "DependencyViolation" or attempt == 9:
                raise
        time.sleep(min(30, 2 * 2 ** attempt))


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Disassociating an address the endpoint does not hold is refused and leaves every held address;
    naming one it holds removes exactly that one, as each request removes a single address.
    """
    r53r = ctx.client("route53resolver")
    ec2 = ctx.client("ec2")
    net = ctx.network()
    subnets = net.subnet_ids
    assert len(subnets) >= 2, f"the network offers {len(subnets)} subnet(s), two are needed"
    first, second = subnets[0], subnets[1]

    group_id = ec2.create_security_group(
        GroupName=ctx.unique_name("sim2real-behav-rslvr-ipsg-"),
        Description="sim2real resolver endpoint address check",
        VpcId=net.vpc_id,
        TagSpecifications=[{"ResourceType": "security-group",
                            "Tags": [{"Key": "sim2real", "Value": CHECK}]}],
    )["GroupId"]
    ctx.on_cleanup(lambda g=group_id: _delete_group(ec2, g))

    endpoint_id = r53r.create_resolver_endpoint(
        CreatorRequestId=str(uuid.uuid4()),
        Name=ctx.unique_name("sim2real-behav-rslvr-ip-"),
        SecurityGroupIds=[group_id],
        Direction="OUTBOUND",
        IpAddresses=[{"SubnetId": first}, {"SubnetId": first}, {"SubnetId": second}],
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["ResolverEndpoint"]["Id"]
    ctx.on_cleanup(lambda e=endpoint_id: _delete_endpoint(ctx, r53r, e), holds_earlier=True)
    assert isinstance(endpoint_id, str) and re.fullmatch(r"rslvr-out-[0-9a-f]+", endpoint_id), (
        f"the create returned outbound endpoint id {endpoint_id!r}")

    status = _until(lambda: _endpoint_status(r53r, endpoint_id),
                    lambda s: s == "OPERATIONAL", _budget(ctx, _READY_CEILING_S), "new endpoint")
    assert status == "OPERATIONAL", f"the new endpoint reads {status!r}, not OPERATIONAL"

    before = _held_addresses(r53r, endpoint_id)
    assert len(before) == 3, f"the endpoint lists {len(before)} addresses, expected the 3 requested"
    in_first = sorted(ip for subnet, ip in before.values() if subnet == first)
    assert len(in_first) == 2, f"the first subnet holds {in_first!r}, expected two addresses"

    blocks = {
        sub["SubnetId"]: ipaddress.ip_network(sub["CidrBlock"])
        for sub in ec2.describe_subnets(SubnetIds=[first, second])["Subnets"]
    }
    for subnet, ip in before.values():
        assert subnet in blocks, f"an address sits in subnet {subnet!r}, not one the endpoint was given"
        addr = ipaddress.ip_address(ip)
        assert addr.version == 4 and addr in blocks[subnet], (
            f"the endpoint lists {ip!r}, not an IPv4 address inside its subnet {blocks[subnet]}")
    block = blocks[first]
    taken = set(in_first)
    stranger = next(str(h) for h in reversed(list(block.hosts())[:-1]) if str(h) not in taken)

    held_code, held_msg = _refused(lambda: r53r.disassociate_resolver_endpoint_ip_address(
        ResolverEndpointId=endpoint_id, IpAddress={"SubnetId": first, "Ip": stranger}))
    assert (held_code, held_msg) == (
        "ResourceNotFoundException", "[RSLVR-00504] The IP Address does not exist."
    ), f"naming an address the endpoint does not hold gave {held_code!r}: {held_msg!r}"

    vague_code, vague_msg = _refused(lambda: r53r.disassociate_resolver_endpoint_ip_address(
        ResolverEndpointId=endpoint_id, IpAddress={"SubnetId": first}))
    assert (vague_code, vague_msg) == (
        "InvalidRequestException",
        "[RSLVR-00503] Need to specify either the IP ID or both subnet and IP address in order"
        " to remove IP address.",
    ), f"naming only a subnet gave {vague_code!r}: {vague_msg!r}"

    unchanged = _held_addresses(r53r, endpoint_id)
    assert unchanged == before, (
        f"the refused requests changed the endpoint's addresses from {before!r} to {unchanged!r}")
    count = r53r.get_resolver_endpoint(ResolverEndpointId=endpoint_id)["ResolverEndpoint"]["IpAddressCount"]
    assert count == 3, f"IpAddressCount after the refused requests is {count!r}, expected 3"

    target = in_first[0]
    victim = next(ip_id for ip_id, (_, ip) in before.items() if ip == target)
    r53r.disassociate_resolver_endpoint_ip_address(
        ResolverEndpointId=endpoint_id, IpAddress={"SubnetId": first, "Ip": target})
    settled = _until(lambda: _endpoint_status(r53r, endpoint_id),
                     lambda s: s == "OPERATIONAL", _budget(ctx, _READY_CEILING_S),
                     "endpoint after removing one address")
    assert settled == "OPERATIONAL", f"the endpoint reads {settled!r} after the removal"
    expected = {k: v for k, v in before.items() if k != victim}
    after = _until(lambda: _held_addresses(r53r, endpoint_id), lambda h: h == expected,
                   _budget(ctx, 120.0), "addresses after removing one")
    assert sorted(ip for _, ip in after.values()) == sorted(
        ip for _, ip in before.values() if ip != target
    ), f"removing {target!r} left {after!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
