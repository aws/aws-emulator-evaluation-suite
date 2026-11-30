"""interface-endpoint-second-subnet-in-an-occupied-zone-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "interface-endpoint-second-subnet-in-an-occupied-zone-rejected"
GROUP = "vpc-endpoint"
SERVICES = ["ec2", "sqs"]

_POLL_S = 300.0
_TEARDOWN_POLL_S = 240.0


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """An SQS interface endpoint takes one subnet per Availability Zone: adding a second subnet in its
    zone is refused DuplicateSubnetsInSameZone and changes nothing, while one in another zone adds an ENI.

    Reference: https://docs.aws.amazon.com/vpc/latest/privatelink/create-interface-endpoint.html
    """
    ec2 = ctx.client("ec2")
    service = f"com.amazonaws.{ctx.region}.sqs"
    estate = _estate(ctx, ec2, service)
    a1, a2, b = estate["a1"], estate["a2"], estate["b"]

    endpoint_id = ec2.create_vpc_endpoint(
        VpcEndpointType="Interface", VpcId=estate["vpc"], ServiceName=service,
        SubnetIds=[a1], SecurityGroupIds=[estate["sg"]], PrivateDnsEnabled=False,
        TagSpecifications=[{"ResourceType": "vpc-endpoint", "Tags": estate["tags"]}],
    )["VpcEndpoint"]["VpcEndpointId"]
    ready = _poll(lambda: _describe(ec2, endpoint_id), lambda e: e["State"] != "pending",
                  description=f"{endpoint_id} left pending")
    assert (ready["State"], ready["SubnetIds"], len(ready["NetworkInterfaceIds"])) == (
        "available", [a1], 1), (
        f"the endpoint created in one subnet reads State={ready['State']!r} "
        f"SubnetIds={ready['SubnetIds']!r} ENIs={ready['NetworkInterfaceIds']!r}"
    )

    # Break exactly one thing: the added subnet sits in the zone the endpoint already occupies.
    message = (f"Found another VPC endpoint subnet in the availability zone of {a2}. VPC endpoint "
               f"subnets should be in different availability zones supported by the VPC endpoint "
               f"service.")
    code, msg = _error(lambda: ec2.modify_vpc_endpoint(VpcEndpointId=endpoint_id,
                                                       AddSubnetIds=[a2]))
    assert code == "DuplicateSubnetsInSameZone", (
        f"adding a second subnet in {estate['az_a']} answered {code!r}: {msg!r}"
    )
    assert msg == message, f"the refusal's message was {msg!r}, expected {message!r}"
    after = _describe(ec2, endpoint_id)
    assert (after["SubnetIds"], len(after["NetworkInterfaceIds"])) == ([a1], 1), (
        f"the refused modify must leave the endpoint on [{a1}] with one ENI, it reads "
        f"SubnetIds={after['SubnetIds']!r} ENIs={after['NetworkInterfaceIds']!r}"
    )
    in_a2 = ec2.describe_network_interfaces(
        Filters=[{"Name": "subnet-id", "Values": [a2]}])["NetworkInterfaces"]
    assert in_a2 == [], f"the refused subnet {a2} holds ENIs {[n['NetworkInterfaceId'] for n in in_a2]!r}"

    # Control: the identical call naming a subnet in another zone is accepted and allocates an ENI.
    assert ec2.modify_vpc_endpoint(VpcEndpointId=endpoint_id, AddSubnetIds=[b])["Return"] is True, (
        f"adding the subnet in {estate['az_b']} was not acknowledged"
    )
    widened = _poll(lambda: _describe(ec2, endpoint_id),
                    lambda e: e["State"] == "available" and sorted(e["SubnetIds"]) == sorted([a1, b])
                    and len(e["NetworkInterfaceIds"]) == 2,
                    description=f"{endpoint_id} available in two subnets with two ENIs")
    enis = ec2.describe_network_interfaces(
        NetworkInterfaceIds=widened["NetworkInterfaceIds"])["NetworkInterfaces"]
    assert sorted(n["SubnetId"] for n in enis) == sorted([a1, b]), (
        f"the endpoint's two ENIs live in {sorted(n['SubnetId'] for n in enis)!r}, expected one in "
        f"each of {sorted([a1, b])!r}"
    )
    zonal = [e["DnsName"] for e in widened["DnsEntries"]
             if f"-{estate['az_b']}.sqs.{ctx.region}." in e["DnsName"]]
    assert len(zonal) == 1, (
        f"the widened endpoint must publish one zonal name for {estate['az_b']}, published "
        f"{sorted(e['DnsName'] for e in widened['DnsEntries'])!r}"
    )


def _describe(ec2, endpoint_id: str) -> dict:
    return ec2.describe_vpc_endpoints(VpcEndpointIds=[endpoint_id])["VpcEndpoints"][0]


def _poll(probe, predicate, *, timeout_s=_POLL_S, interval_s=5.0, description="condition"):
    """Poll probe() until predicate(result); raises naming the last observation."""
    deadline = time.monotonic() + timeout_s
    while True:
        last = probe()
        if predicate(last):
            return last
        if time.monotonic() >= deadline:
            raise AssertionError(f"{description} not met within {timeout_s}s; last {last!r}")
        time.sleep(interval_s)


def _error(fn) -> tuple:
    """(code, message) of the ClientError fn() raises; a success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the call succeeded; real AWS refuses it: {result!r}")


def _estate(ctx, ec2, service_name: str) -> dict:
    """A VPC with two subnets in one zone and one in another, all in zones the service offers."""
    tags_ = [{"Key": "Name", "Value": ctx.unique_name("sim2real-scn-vpce-")},
             {"Key": "sim2real", "Value": CHECK}]
    cidr = "10.44.0.0/16"
    vpc = ec2.create_vpc(
        CidrBlock=cidr, TagSpecifications=[{"ResourceType": "vpc", "Tags": tags_}]
    )["Vpc"]["VpcId"]
    # One teardown for the whole VPC: it discovers endpoints, groups and subnets in dependency order.
    ctx.on_cleanup(lambda: _teardown_vpc(ctx, vpc))
    offered = set(ec2.describe_vpc_endpoint_services(
        Filters=[{"Name": "service-name", "Values": [service_name]}]
    )["ServiceDetails"][0]["AvailabilityZones"])
    usable = sorted(
        z["ZoneName"] for z in ec2.describe_availability_zones(
            Filters=[{"Name": "state", "Values": ["available"]}]
        )["AvailabilityZones"] if z["ZoneName"] in offered
    )
    assert len(usable) >= 2, f"{service_name} is offered in fewer than two available zones: {usable!r}"

    def subnet(block: str, az: str) -> str:
        return ec2.create_subnet(
            VpcId=vpc, CidrBlock=block, AvailabilityZone=az,
            TagSpecifications=[{"ResourceType": "subnet", "Tags": tags_}],
        )["Subnet"]["SubnetId"]

    a1, a2, b = (subnet("10.44.1.0/24", usable[0]), subnet("10.44.2.0/24", usable[0]),
                 subnet("10.44.3.0/24", usable[1]))
    sg = ec2.create_security_group(
        GroupName=ctx.unique_name("sim2real-scn-vpce-"), VpcId=vpc,
        Description="sim2real: HTTPS from inside the VPC to an interface endpoint",
        TagSpecifications=[{"ResourceType": "security-group", "Tags": tags_}],
    )["GroupId"]
    ec2.authorize_security_group_ingress(GroupId=sg, IpPermissions=[{
        "IpProtocol": "tcp", "FromPort": 443, "ToPort": 443,
        "IpRanges": [{"CidrIp": cidr, "Description": "HTTPS from VPC"}],
    }])
    return {"vpc": vpc, "a1": a1, "a2": a2, "b": b, "sg": sg, "az_a": usable[0],
            "az_b": usable[1], "tags": tags_}


def _teardown_vpc(ctx, vpc: str) -> None:
    """Delete the endpoints (waiting for their ENIs), groups, subnets, then the VPC; a failure raises."""
    ec2 = ctx.client("ec2")
    in_vpc = [{"Name": "vpc-id", "Values": [vpc]}]
    endpoints = [e["VpcEndpointId"] for e in ec2.describe_vpc_endpoints(Filters=in_vpc)["VpcEndpoints"]
                 if e["State"] != "deleted"]
    if endpoints:
        ec2.delete_vpc_endpoints(VpcEndpointIds=endpoints)
    deadline = time.monotonic() + _TEARDOWN_POLL_S
    while True:
        left = [e for e in ec2.describe_vpc_endpoints(Filters=in_vpc)["VpcEndpoints"]
                if e["State"] != "deleted"]
        enis = ec2.describe_network_interfaces(Filters=in_vpc)["NetworkInterfaces"]
        if not left and not enis:
            break
        if time.monotonic() >= deadline:
            raise RuntimeError(f"endpoints {[e['VpcEndpointId'] for e in left]!r} or ENIs "
                               f"{[n['NetworkInterfaceId'] for n in enis]!r} still in {vpc} after "
                               f"{_TEARDOWN_POLL_S}s")
        time.sleep(5.0)
    for group in ec2.describe_security_groups(Filters=in_vpc)["SecurityGroups"]:
        if group["GroupName"] != "default":
            _retry_delete(lambda gid=group["GroupId"]: ec2.delete_security_group(GroupId=gid),
                          f"security group {group['GroupId']}")
    for subnet in ec2.describe_subnets(Filters=in_vpc)["Subnets"]:
        _retry_delete(lambda sid=subnet["SubnetId"]: ec2.delete_subnet(SubnetId=sid),
                      f"subnet {subnet['SubnetId']}")
    _retry_delete(lambda: ec2.delete_vpc(VpcId=vpc), f"vpc {vpc}")


def _retry_delete(fn, what: str) -> None:
    """Retry a VPC-scoped delete past DependencyViolation only; anything else, or the deadline, raises."""
    deadline = time.monotonic() + _TEARDOWN_POLL_S
    while True:
        try:
            fn()
            return
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "DependencyViolation" or time.monotonic() >= deadline:
                raise RuntimeError(f"could not delete {what}: {exc}") from exc
        time.sleep(5.0)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
