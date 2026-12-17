"""dual-stack-public-hostname-type-on-ipv6-only-interface-rejected."""
from __future__ import annotations

import ipaddress
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "dual-stack-public-hostname-type-on-ipv6-only-interface-rejected"
GROUP = "public-hostname-types"
SERVICES = ["ec2"]

_LABEL = "eni-hostname-type-refusal"


def _teardown(undo, *not_found):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(call):
    """The (code, message) a refused call answers; raise when the call is accepted."""
    try:
        result = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was accepted and answered {result!r}")


def _settle(read, ok, *, cap_s, about):
    """Read until ``ok`` holds; raise naming the last value when ``cap_s`` runs out."""
    stop = time.monotonic() + cap_s
    while True:
        value = read()
        if ok(value):
            return value
        if time.monotonic() >= stop:
            raise AssertionError(f"no {about} within {cap_s:.0f}s; last read {value!r}")
        time.sleep(2)


def _bounded(ctx, want_s):
    left = ctx.time_left()
    return want_s if left is None else max(5.0, min(want_s, left - 20.0))


def _labels(kind, name):
    return [{"ResourceType": kind, "Tags": [{"Key": "Name", "Value": name},
                                            {"Key": "sim2real", "Value": _LABEL}]}]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """An interface with an IPv6 address and no public IPv4 takes the IPv6 public hostname type but
    is refused the dual-stack type, and the refusal leaves its hostname type unchanged.

    Reference: https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/hostname-types.html
    """
    ec2 = ctx.client("ec2")
    name = ctx.unique_name("sim2real-hosttype-")
    vpc = ec2.create_vpc(CidrBlock="10.47.0.0/16", AmazonProvidedIpv6CidrBlock=True,
                         TagSpecifications=_labels("vpc", name))["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_vpc(VpcId=vpc), "InvalidVpcID.NotFound"))
    v6_block = _settle(
        lambda: [a["Ipv6CidrBlock"] for a in ec2.describe_vpcs(VpcIds=[vpc])["Vpcs"][0].get(
            "Ipv6CidrBlockAssociationSet", []) if a["Ipv6CidrBlockState"]["State"] == "associated"],
        bool, cap_s=_bounded(ctx, 120), about="associated IPv6 block")[0]
    ec2.modify_vpc_attribute(VpcId=vpc, EnableDnsHostnames={"Value": True})
    subnet = ec2.create_subnet(
        VpcId=vpc, CidrBlock="10.47.4.0/24",
        Ipv6CidrBlock=str(next(ipaddress.ip_network(v6_block).subnets(new_prefix=64))),
        TagSpecifications=_labels("subnet", name))["Subnet"]["SubnetId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_subnet(SubnetId=subnet), "InvalidSubnetID.NotFound"))
    eni = ec2.create_network_interface(
        SubnetId=subnet, Ipv6AddressCount=1, Description=name,
        TagSpecifications=_labels("network-interface", name))["NetworkInterface"]
    eni_id = eni["NetworkInterfaceId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_network_interface(NetworkInterfaceId=eni_id),
                             "InvalidNetworkInterfaceID.NotFound"))
    assert eni_id.startswith("eni-") and len(eni["Ipv6Addresses"]) == 1, (
        f"interface {eni_id!r} carries IPv6 addresses {eni['Ipv6Addresses']!r}")
    assert "Association" not in eni, f"the interface has a public IPv4 association: {eni!r}"

    def options():
        return ec2.describe_network_interfaces(
            NetworkInterfaceIds=[eni_id])["NetworkInterfaces"][0].get("PublicIpDnsNameOptions", {})

    accepted = ec2.modify_public_ip_dns_name_options(NetworkInterfaceId=eni_id,
                                                     HostnameType="public-ipv6-dns-name")
    assert accepted["Successful"] is True, f"the IPv6 hostname type answered {accepted!r}"
    before = _settle(options, lambda o: o.get("DnsHostnameType") == "public-ipv6-dns-name",
                     cap_s=_bounded(ctx, 120), about="IPv6 hostname type on the interface")
    assert before.get("PublicIpv6DnsName"), f"no IPv6 public hostname after the change: {before!r}"

    got = _refusal(lambda: ec2.modify_public_ip_dns_name_options(
        NetworkInterfaceId=eni_id, HostnameType="public-dual-stack-dns-name"))
    assert got == ("UnsupportedOperation", "Provided interface must contain an ipv4 address"), f"the dual-stack type answered {got!r}"

    after = _settle(options, lambda o: o == before, cap_s=_bounded(ctx, 30),
                    about="unchanged hostname options after the refusal")
    assert after.get("DnsHostnameType") == "public-ipv6-dns-name", (
        f"the refused change moved the hostname type: {after!r}")
    assert not after.get("PublicDualStackDnsName"), (
        f"a dual-stack name appeared after the refusal: {after!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
