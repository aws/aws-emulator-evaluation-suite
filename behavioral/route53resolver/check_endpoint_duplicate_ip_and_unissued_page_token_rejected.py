"""endpoint-duplicate-ip-and-unissued-page-token-rejected."""
from __future__ import annotations

import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "endpoint-duplicate-ip-and-unissued-page-token-rejected"
GROUP = "endpoint-ip-addresses"
SERVICES = ["route53resolver"]

_VPC_CIDR = "10.64.0.0/16"
_SUBNET_CIDR = "10.64.8.0/24"
_FIRST_IP = "10.64.8.30"
_SECOND_IP = "10.64.8.31"
_UNISSUED_TOKEN = "page-token-never-issued"
_WAIT_BUDGET_S = 600
_ENDPOINT_ID = re.compile(r"^rslvr-out-[0-9a-f]{17}$")
_IP_ID = re.compile(r"^rni-[0-9a-f]{17}$")
_SUBNET_SUFFIX = re.compile(r"[0-9a-f]{8,17}")


def _refusal(fn):
    """(code, HTTP status, message) of the ClientError ``fn`` raises; a success fails the check."""
    try:
        result = fn()
    except ClientError as exc:
        return (
            exc.response["Error"]["Code"],
            exc.response["ResponseMetadata"]["HTTPStatusCode"],
            exc.response["Error"].get("Message"),
        )
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _poll(ctx, read, done, what):
    """Re-read until ``done(value)``, bounded by the time the runner leaves."""
    left = ctx.time_left()
    budget = max(30.0, min(_WAIT_BUDGET_S, (left if left is not None else _WAIT_BUDGET_S) - 30.0))
    deadline = time.monotonic() + budget
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached within {budget:.0f}s; last read {value!r}")
        time.sleep(2)


def _pairs(ips):
    return sorted((a["SubnetId"], a["Ip"], a["Status"]) for a in ips)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Adding an IP an endpoint already holds is refused as ResourceExistsException and adds nothing;
    a NextToken the list never issued is refused as InvalidNextTokenException, while issued tokens page.
    """
    ec2 = ctx.client("ec2")
    r53r = ctx.client("route53resolver")
    endpoint_state = {"value": "absent"}
    tagged = [{"Key": "sim2real", "Value": CHECK}]

    def _network_free(what):
        if endpoint_state["value"] != "absent":
            raise AssertionError(f"{what} left in place: its resolver endpoint is {endpoint_state['value']}")

    vpc_id = ec2.create_vpc(
        CidrBlock=_VPC_CIDR,
        TagSpecifications=[{"ResourceType": "vpc", "Tags": tagged + [
            {"Key": "Name", "Value": ctx.unique_name("sim2real-behav-r53r-vpc-")}]}],
    )["Vpc"]["VpcId"]

    def _delete_vpc(v=vpc_id):
        _network_free(f"VPC {v}")
        ec2.delete_vpc(VpcId=v)

    ctx.on_cleanup(_delete_vpc)

    zones = sorted(
        z["ZoneName"] for z in ec2.describe_availability_zones(
            Filters=[{"Name": "state", "Values": ["available"]}])["AvailabilityZones"]
    )
    assert zones, f"no available zone in {ctx.region!r}"
    subnet_id = ec2.create_subnet(
        VpcId=vpc_id, CidrBlock=_SUBNET_CIDR, AvailabilityZone=zones[0],
        TagSpecifications=[{"ResourceType": "subnet", "Tags": tagged}],
    )["Subnet"]["SubnetId"]

    def _delete_subnet(s=subnet_id):
        _network_free(f"subnet {s}")
        _poll(ctx, lambda: ec2.describe_network_interfaces(
            Filters=[{"Name": "subnet-id", "Values": [s]}])["NetworkInterfaces"],
            lambda enis: not enis, f"network interfaces in {s} released")
        ec2.delete_subnet(SubnetId=s)

    ctx.on_cleanup(_delete_subnet)

    group_id = ec2.create_security_group(
        VpcId=vpc_id, GroupName=ctx.unique_name("sim2real-behav-r53r-sg-"),
        Description="sim2real outbound resolver endpoint",
        TagSpecifications=[{"ResourceType": "security-group", "Tags": tagged}],
    )["GroupId"]

    def _delete_group(g=group_id):
        _network_free(f"security group {g}")
        ec2.delete_security_group(GroupId=g)

    ctx.on_cleanup(_delete_group)

    endpoint_state["value"] = "being created"
    try:
        created = r53r.create_resolver_endpoint(
            CreatorRequestId=str(uuid.uuid4()), Name=ctx.unique_name("sim2real-behav-r53r-ep-"),
            SecurityGroupIds=[group_id], Direction="OUTBOUND",
            IpAddresses=[{"SubnetId": subnet_id, "Ip": _FIRST_IP}, {"SubnetId": subnet_id, "Ip": _SECOND_IP}],
            Tags=tagged,
        )["ResolverEndpoint"]
    except ClientError:
        endpoint_state["value"] = "absent"
        raise
    endpoint_id = created["Id"]

    def _endpoint_status(e):
        try:
            return r53r.get_resolver_endpoint(ResolverEndpointId=e)["ResolverEndpoint"]["Status"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return "deleted"
            raise

    def _delete_endpoint(e=endpoint_id):
        status = _poll(ctx, lambda: _endpoint_status(e), lambda s: s not in ("CREATING", "UPDATING"),
                       f"endpoint {e} out of its creating state")
        endpoint_state["value"] = status
        if status != "deleted":
            try:
                r53r.delete_resolver_endpoint(ResolverEndpointId=e)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                    raise
            endpoint_state["value"] = "deleting"
            _poll(ctx, lambda: _endpoint_status(e), lambda s: s == "deleted", f"endpoint {e} deleted")
        endpoint_state["value"] = "absent"

    ctx.on_cleanup(_delete_endpoint)
    assert _ENDPOINT_ID.match(endpoint_id), f"endpoint id {endpoint_id!r} is not an outbound endpoint id"

    final = _poll(ctx, lambda: _endpoint_status(endpoint_id), lambda s: s not in ("CREATING",),
                  "endpoint out of CREATING")
    assert final == "OPERATIONAL", f"endpoint settled as {final!r}, expected 'OPERATIONAL'"

    held = r53r.list_resolver_endpoint_ip_addresses(ResolverEndpointId=endpoint_id)["IpAddresses"]
    expected = sorted([(subnet_id, _FIRST_IP, "ATTACHED"), (subnet_id, _SECOND_IP, "ATTACHED")])
    assert _pairs(held) == expected, f"endpoint holds {_pairs(held)!r}, expected {expected!r}"
    for address in held:
        assert _IP_ID.match(address["IpId"]), f"IpId {address['IpId']!r} is not an endpoint IP id"

    code, status, message = _refusal(lambda: r53r.associate_resolver_endpoint_ip_address(
        ResolverEndpointId=endpoint_id, IpAddress={"SubnetId": subnet_id, "Ip": _FIRST_IP}))
    assert code == "ResourceExistsException", f"re-adding a held IP gave {code!r}"
    assert status == 400, f"re-adding a held IP answered HTTP {status!r}"
    held_head = f'[RSLVR-00407] The IP address "{_FIRST_IP}" in subnet "subnet-'
    held_tail = '" is already in use.'
    assert message.startswith(held_head) and message.endswith(held_tail), (
        f"re-adding a held IP gave message {message!r}"
    )
    assert _SUBNET_SUFFIX.fullmatch(message[len(held_head):-len(held_tail)]), (
        f"re-adding a held IP named no subnet id in {message!r}"
    )

    after = r53r.get_resolver_endpoint(ResolverEndpointId=endpoint_id)["ResolverEndpoint"]
    assert after["IpAddressCount"] == 2, f"IpAddressCount became {after['IpAddressCount']!r} after the refusal"
    still = r53r.list_resolver_endpoint_ip_addresses(ResolverEndpointId=endpoint_id)["IpAddresses"]
    assert _pairs(still) == expected, f"after the refusal the endpoint holds {_pairs(still)!r}"

    first = r53r.list_resolver_endpoint_ip_addresses(ResolverEndpointId=endpoint_id, MaxResults=1)
    assert len(first["IpAddresses"]) == 1, f"a one-item page held {first['IpAddresses']!r}"
    token = first.get("NextToken")
    assert token, f"a one-item page of two addresses carried no NextToken: {first!r}"
    second = r53r.list_resolver_endpoint_ip_addresses(
        ResolverEndpointId=endpoint_id, MaxResults=1, NextToken=token)
    assert not second.get("NextToken"), f"the last page still carried a NextToken: {second!r}"
    paged = _pairs(first["IpAddresses"] + second["IpAddresses"])
    assert paged == expected, f"two pages listed {paged!r}, expected {expected!r}"

    code, status, message = _refusal(lambda: r53r.list_resolver_endpoint_ip_addresses(
        ResolverEndpointId=endpoint_id, NextToken=_UNISSUED_TOKEN))
    assert code == "InvalidNextTokenException", f"an unissued NextToken gave {code!r}"
    assert status == 400, f"an unissued NextToken answered HTTP {status!r}"
    assert message.startswith('[RSLVR-00302] Invalid next token: "') and message.endswith(
        '", invalid version.'
    ), f"an unissued NextToken gave message {message!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
