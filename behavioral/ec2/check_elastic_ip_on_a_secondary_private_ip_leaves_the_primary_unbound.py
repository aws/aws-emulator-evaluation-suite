"""elastic-ip-on-a-secondary-private-ip-leaves-the-primary-unbound."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "elastic-ip-on-a-secondary-private-ip-leaves-the-primary-unbound"
GROUP = "elastic-ip"
SERVICES = ["ec2"]


def _undo(fn, *gone_codes):
    """A cleanup calling ``fn``; only the resource's own not-found codes count as already gone."""

    def call() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise

    return call


def _labels(kind, name):
    return [{"ResourceType": kind, "Tags": [{"Key": "sim2real", "Value": name},
                                            {"Key": "Name", "Value": name}]}]


def _first_zone(ec2):
    zones = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]},
                 {"Name": "zone-type", "Values": ["availability-zone"]}])["AvailabilityZones"])
    assert zones, "the region lists no available availability zone"
    return zones[0]


def _wait_until(read, done, what, budget_s=90.0):
    """Poll ``read`` until ``done`` holds on its answer; raise naming ``what`` on timeout."""
    deadline = time.monotonic() + budget_s
    while True:
        seen = read()
        if done(seen):
            return seen
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} did not settle within {budget_s}s; last read {seen!r}")
        time.sleep(2)


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """An Elastic IP associated with an interface's secondary private address binds only that address and
    leaves the primary unbound; a second one associated without PrivateIpAddress then binds the primary,
    and each AssociationId reads back on both the address and the interface.

    Reference: https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_AssociateAddress.html
    """
    ec2 = ctx.client("ec2")
    name = ctx.unique_name("sim2real-eip2nd-")

    def shaped(value, prefix, origin):
        assert value.startswith(prefix) and len(value) > len(prefix), (
            f"{origin} returned an id of shape {value[:len(prefix)]!r}, expected {prefix}<hex>")
        return value

    vpc = ec2.create_vpc(CidrBlock="10.77.0.0/16", TagSpecifications=_labels("vpc", name))["Vpc"]["VpcId"]
    ctx.on_cleanup(_undo(lambda: ec2.delete_vpc(VpcId=vpc), "InvalidVpcID.NotFound"))
    shaped(vpc, "vpc-", "CreateVpc")
    igw = ec2.create_internet_gateway(
        TagSpecifications=_labels("internet-gateway", name))["InternetGateway"]["InternetGatewayId"]
    ctx.on_cleanup(_undo(lambda: ec2.delete_internet_gateway(InternetGatewayId=igw),
                         "InvalidInternetGatewayID.NotFound"))
    shaped(igw, "igw-", "CreateInternetGateway")
    ec2.attach_internet_gateway(InternetGatewayId=igw, VpcId=vpc)
    ctx.on_cleanup(_undo(lambda: ec2.detach_internet_gateway(InternetGatewayId=igw, VpcId=vpc),
                         "Gateway.NotAttached", "InvalidInternetGatewayID.NotFound"))
    subnet = ec2.create_subnet(VpcId=vpc, CidrBlock="10.77.1.0/24", AvailabilityZone=_first_zone(ec2),
                               TagSpecifications=_labels("subnet", name))["Subnet"]["SubnetId"]
    ctx.on_cleanup(_undo(lambda: ec2.delete_subnet(SubnetId=subnet), "InvalidSubnetID.NotFound"))
    shaped(subnet, "subnet-", "CreateSubnet")
    eni = ec2.create_network_interface(
        SubnetId=subnet, SecondaryPrivateIpAddressCount=1, Description=name,
        TagSpecifications=_labels("network-interface", name))["NetworkInterface"]
    eni_id = eni["NetworkInterfaceId"]
    ctx.on_cleanup(_undo(lambda: ec2.delete_network_interface(NetworkInterfaceId=eni_id),
                         "InvalidNetworkInterfaceID.NotFound"))
    shaped(eni_id, "eni-", "CreateNetworkInterface")
    primary = eni["PrivateIpAddress"]
    secondary = [p["PrivateIpAddress"] for p in eni["PrivateIpAddresses"] if not p["Primary"]]
    assert len(secondary) == 1, f"interface holds secondary addresses {secondary!r}, expected one"
    secondary = secondary[0]

    allocs = []
    for _ in range(2):
        alloc = ec2.allocate_address(Domain="vpc", TagSpecifications=_labels("elastic-ip", name))
        ctx.on_cleanup(_undo(lambda a=alloc["AllocationId"]: ec2.release_address(AllocationId=a),
                             "InvalidAllocationID.NotFound"))
        allocs.append((shaped(alloc["AllocationId"], "eipalloc-", "AllocateAddress"), alloc["PublicIp"]))
    (alloc_a, ip_a), (alloc_b, ip_b) = allocs

    def _per_ip():
        nic = ec2.describe_network_interfaces(NetworkInterfaceIds=[eni_id])["NetworkInterfaces"][0]
        return {p["PrivateIpAddress"]: ((p.get("Association") or {}).get("PublicIp"),
                                        (p.get("Association") or {}).get("AssociationId"))
                for p in nic["PrivateIpAddresses"]}

    def _shown(per_ip, assocs):
        """The interface map with association ids replaced by which recorded association they match."""
        names = {v: k for k, v in assocs.items()}
        return {ip: (pub, names.get(aid, None if aid is None else "unknown")) for ip, (pub, aid) in per_ip.items()}

    assoc_b = shaped(ec2.associate_address(AllocationId=alloc_b, NetworkInterfaceId=eni_id,
                                           PrivateIpAddress=secondary)["AssociationId"],
                     "eipassoc-", "AssociateAddress")
    ctx.on_cleanup(_undo(lambda: ec2.disassociate_address(AssociationId=assoc_b),
                         "InvalidAssociationID.NotFound"))
    per_ip = _wait_until(_per_ip, lambda m: m.get(secondary, (None,))[0], "the secondary's association")
    assert per_ip == {primary: (None, None), secondary: (ip_b, assoc_b)}, (
        f"with only the secondary associated the interface maps {_shown(per_ip, {'b': assoc_b})!r}, "
        f"expected {primary}->unbound, {secondary}->{ip_b} by association b")

    assoc_a = shaped(ec2.associate_address(AllocationId=alloc_a, NetworkInterfaceId=eni_id)["AssociationId"],
                     "eipassoc-", "AssociateAddress")
    ctx.on_cleanup(_undo(lambda: ec2.disassociate_address(AssociationId=assoc_a),
                         "InvalidAssociationID.NotFound"))
    assert assoc_a != assoc_b, "two associations of two addresses returned the same AssociationId"

    rows = ec2.describe_addresses(AllocationIds=[alloc_a, alloc_b])["Addresses"]
    by_alloc = {r["AllocationId"]: r for r in rows}
    assert set(by_alloc) == {alloc_a, alloc_b}, f"DescribeAddresses returned {len(rows)} row(s)"
    got = {a: (by_alloc[a].get("AssociationId"), by_alloc[a].get("NetworkInterfaceId"),
               by_alloc[a].get("PrivateIpAddress")) for a in by_alloc}
    assert got[alloc_a] == (assoc_a, eni_id, primary), (
        f"the address associated without PrivateIpAddress reads (association match, interface match, "
        f"private ip) = {(got[alloc_a][0] == assoc_a, got[alloc_a][1] == eni_id, got[alloc_a][2])!r}, "
        f"expected the primary {primary!r}")
    assert got[alloc_b] == (assoc_b, eni_id, secondary), (
        f"the address associated with {secondary!r} reads (association match, interface match, "
        f"private ip) = {(got[alloc_b][0] == assoc_b, got[alloc_b][1] == eni_id, got[alloc_b][2])!r}")

    both = {"a": assoc_a, "b": assoc_b}
    per_ip = _wait_until(_per_ip, lambda m: m.get(primary, (None,))[0], "the primary's association")
    assert per_ip == {primary: (ip_a, assoc_a), secondary: (ip_b, assoc_b)}, (
        f"the interface maps {_shown(per_ip, both)!r}, expected {primary}->{ip_a} by association a, "
        f"{secondary}->{ip_b} by association b")

    ec2.disassociate_address(AssociationId=assoc_b)
    per_ip = _wait_until(_per_ip, lambda m: m.get(secondary, (None,))[0] is None, "secondary disassociation")
    assert per_ip == {primary: (ip_a, assoc_a), secondary: (None, None)}, (
        f"after disassociating the secondary's address the interface maps {_shown(per_ip, both)!r}, "
        f"expected only {primary}->{ip_a} by association a")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
