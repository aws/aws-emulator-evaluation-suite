"""classic-secure-listener-without-certificate-rejected-and-subnet-untouched."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "classic-secure-listener-without-certificate-rejected-and-subnet-untouched"
GROUP = "secure-listener-certificate"
SERVICES = ["ec2", "elb"]

_VPC_CIDR = "10.86.0.0/16"
_SUBNET_CIDR = "10.86.12.0/24"


def _tagged(kind: str, label: str) -> list[dict]:
    return [{"ResourceType": kind, "Tags": [{"Key": "sim2real", "Value": CHECK}, {"Key": "Name", "Value": label}]}]


def _undo(fn, *gone_codes: str):
    """Cleanup that runs ``fn`` and raises on anything but the resource's own not-found codes."""

    def _go() -> None:
        try:
            fn()
        except ClientError as err:
            if err.response["Error"]["Code"] not in gone_codes:
                raise

    return _go


def _refused(fn) -> tuple[str, str]:
    """``(code, message)`` of the refusal ``fn`` raises; an accepted call fails the check."""
    try:
        answer = fn()
    except ClientError as err:
        return err.response["Error"]["Code"], err.response["Error"].get("Message", "")
    raise AssertionError(f"the request was accepted although it should be refused: {answer!r}")


def _subnet_state(ec2, subnet_id: str) -> tuple[int, list[str]]:
    """Free addresses in the subnet and the ids of the interfaces placed in it."""
    free = ec2.describe_subnets(SubnetIds=[subnet_id])["Subnets"][0]["AvailableIpAddressCount"]
    pages = ec2.get_paginator("describe_network_interfaces").paginate(
        Filters=[{"Name": "subnet-id", "Values": [subnet_id]}]
    )
    enis = sorted(e["NetworkInterfaceId"] for p in pages for e in p["NetworkInterfaces"])
    return free, enis


def _settled(read, ok, budget_s: float = 60.0):
    """Re-read until ``ok`` holds or the budget is spent; return the last read either way."""
    stop = time.monotonic() + budget_s
    while True:
        value = read()
        if ok(value) or time.monotonic() > stop:
            return value
        time.sleep(2)


@tags("axis:rejection", "cap:c4", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A Classic Load Balancer with an HTTPS or SSL listener and no server certificate is refused,
    no load balancer exists afterwards, and the named subnet gains no interface while it still
    accepts one of its own.

    Reference: https://docs.aws.amazon.com/elasticloadbalancing/latest/classic/elb-create-https-ssl-load-balancer.html
    """
    ec2 = ctx.client("ec2")
    elb = ctx.client("elb")
    name = ctx.unique_name("sim2real-xsvc-tls")[:32]

    zone = sorted(
        z["ZoneName"]
        for z in ec2.describe_availability_zones(
            Filters=[{"Name": "state", "Values": ["available"]}, {"Name": "zone-type", "Values": ["availability-zone"]}]
        )["AvailabilityZones"]
    )
    assert zone, f"{ctx.region} lists no available availability zone"

    vpc_id = ec2.create_vpc(CidrBlock=_VPC_CIDR, TagSpecifications=_tagged("vpc", name))["Vpc"]["VpcId"]
    ctx.on_cleanup(_undo(lambda: ec2.delete_vpc(VpcId=vpc_id), "InvalidVpcID.NotFound"))
    assert re.fullmatch(r"vpc-[0-9a-f]{17}", vpc_id), f"VPC id of length {len(vpc_id)} has no vpc- form"
    subnet = ec2.create_subnet(
        VpcId=vpc_id, CidrBlock=_SUBNET_CIDR, AvailabilityZone=zone[0], TagSpecifications=_tagged("subnet", name)
    )["Subnet"]
    subnet_id, subnet_arn = subnet["SubnetId"], subnet["SubnetArn"]
    ctx.on_cleanup(_undo(lambda: ec2.delete_subnet(SubnetId=subnet_id), "InvalidSubnetID.NotFound"))
    group_id = ec2.create_security_group(
        GroupName=name, Description="sim2real secure listener group", VpcId=vpc_id,
        TagSpecifications=_tagged("security-group", name),
    )["GroupId"]
    ctx.on_cleanup(_undo(lambda: ec2.delete_security_group(GroupId=group_id), "InvalidGroup.NotFound"))
    assert re.fullmatch(r"sg-[0-9a-f]{17}", group_id), f"group id of length {len(group_id)} has no sg- form"
    assert re.fullmatch(r"subnet-[0-9a-f]{17}", subnet_id), f"subnet id of length {len(subnet_id)} has no subnet- form"

    before = _subnet_state(ec2, subnet_id)
    assert before[1] == [], f"the new subnet already holds {len(before[1])} interface(s)"

    def _create(listener: dict):
        return elb.create_load_balancer(
            LoadBalancerName=name, Listeners=[listener], Subnets=[subnet_id], SecurityGroups=[group_id],
            Scheme="internal", Tags=[{"Key": "sim2real", "Value": CHECK}],
        )

    # Registered before the refused creates: an accepted one would otherwise leave a load balancer.
    ctx.on_cleanup(_undo(lambda: elb.delete_load_balancer(LoadBalancerName=name), "LoadBalancerNotFound"))

    https = _refused(lambda: _create(
        {"Protocol": "HTTPS", "LoadBalancerPort": 443, "InstanceProtocol": "HTTP", "InstancePort": 80}
    ))
    assert https == ("ValidationError", "Secure Listeners need to specify a SSLCertificateId"), (
        f"an HTTPS listener with no certificate answered {https!r}"
    )
    ssl = _refused(lambda: _create(
        {"Protocol": "SSL", "LoadBalancerPort": 8443, "InstanceProtocol": "TCP", "InstancePort": 8080}
    ))
    assert ssl == https, f"an SSL listener with no certificate answered {ssl!r}, the HTTPS one {https!r}"

    # The certificate member is what is read: one naming a certificate that does not exist is a
    # different refusal.
    partition = subnet_arn.split(":")[1]
    missing_cert = f"arn:{partition}:iam::{ctx.account}:server-certificate/{name}"
    named = _refused(lambda: _create({
        "Protocol": "HTTPS", "LoadBalancerPort": 443, "InstanceProtocol": "HTTP", "InstancePort": 80,
        "SSLCertificateId": missing_cert,
    }))
    assert named == ("CertificateNotFound", f"Server Certificate not found for the key: {missing_cert}"), (
        f"an HTTPS listener naming an absent certificate answered {named!r}"
    )

    absent = _refused(lambda: elb.describe_load_balancers(LoadBalancerNames=[name]))
    assert absent == ("LoadBalancerNotFound", f"There is no ACTIVE Load Balancer named '{name}'"), (
        f"describing the refused load balancer answered {absent!r}"
    )
    after = _subnet_state(ec2, subnet_id)
    assert after == before, f"the subnet went from {before!r} to {after!r} after only refused creates"

    # Control: the same subnet and group accept an interface, so the network was never the refusal.
    eni_id = ec2.create_network_interface(
        SubnetId=subnet_id, Groups=[group_id], Description=f"sim2real {name}",
        TagSpecifications=_tagged("network-interface", name),
    )["NetworkInterface"]["NetworkInterfaceId"]
    ctx.on_cleanup(_undo(lambda: ec2.delete_network_interface(NetworkInterfaceId=eni_id),
                         "InvalidNetworkInterfaceID.NotFound"))
    assert re.fullmatch(r"eni-[0-9a-f]{17}", eni_id), f"interface id of length {len(eni_id)} has no eni- form"
    with_control = _settled(lambda: _subnet_state(ec2, subnet_id), lambda v: v == (before[0] - 1, [eni_id]))
    assert with_control == (before[0] - 1, [eni_id]), (
        f"after one interface the subnet reads {with_control!r}, expected one address fewer than {before[0]}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
