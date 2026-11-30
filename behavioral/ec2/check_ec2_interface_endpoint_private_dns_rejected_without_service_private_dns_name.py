"""ec2-interface-endpoint-private-dns-rejected-without-service-private-dns-name."""

from __future__ import annotations

import time

from behavioral_harness import tags

CHECK = "ec2-interface-endpoint-private-dns-rejected-without-service-private-dns-name"
GROUP = "vpc-endpoint-validation"
SERVICES = ["ec2"]

_TEARDOWN_POLL_S = 480.0


@tags("axis:rejection", "cap:c1", "cap:c5", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """PrivateDnsEnabled=True is refused for iot.data, which publishes no private DNS name.

    In the same VPC and subnet, with DNS support and DNS hostnames both on, the identical request
    is refused for iot.data and accepted for ssm, because only ssm publishes a private DNS name.
    """
    ec2 = ctx.client("ec2")
    iot_data = f"com.amazonaws.{ctx.region}.iot.data"
    ssm = f"com.amazonaws.{ctx.region}.ssm"
    estate = _estate(ctx, ec2, iot_data)

    # DNS support and DNS hostnames are both on, so any refusal below is about the SERVICE. A fresh
    # VPC has hostnames OFF, and leaving them off produces a different InvalidParameter about the VPC
    # attributes — which would have made this check pass for the wrong reason.
    for attribute, expected in (("enableDnsSupport", True), ("enableDnsHostnames", True)):
        value = ec2.describe_vpc_attribute(
            VpcId=estate["vpc"], Attribute=attribute
        )[attribute[0].upper() + attribute[1:]]["Value"]
        assert value is expected, (
            f"{attribute} on {estate['vpc']!r} is {value!r}, expected {expected!r} before the "
            f"private-DNS request can isolate the service's own capability"
        )

    got = _error(lambda: ec2.create_vpc_endpoint(
        VpcEndpointType="Interface", VpcId=estate["vpc"], ServiceName=iot_data,
        SubnetIds=[estate["subnet"]], SecurityGroupIds=[estate["sg"]], PrivateDnsEnabled=True,
    ))
    want = ("InvalidParameter", f"Private DNS can't be enabled because the service {iot_data} "
             "does not provide a private DNS name.")
    assert got == want, (
        f"CreateVpcEndpoint for {iot_data} with PrivateDnsEnabled=True raised {got!r}, expected "
        f"{want!r} — the service publishes no private DNS name to attach"
    )

    # The effect is absent: the refused request created nothing.
    existing = _endpoints_in_vpc(ec2, estate["vpc"])
    assert existing == [], (
        f"the refused CreateVpcEndpoint left endpoints {existing!r} in {estate['vpc']!r}"
    )

    # The positive control: the identical request for a service that DOES publish a private DNS name
    # is accepted, in the same VPC and subnet, with the same security group.
    control = ec2.create_vpc_endpoint(
        VpcEndpointType="Interface", VpcId=estate["vpc"], ServiceName=ssm,
        SubnetIds=[estate["subnet"]], SecurityGroupIds=[estate["sg"]], PrivateDnsEnabled=True,
        TagSpecifications=[{"ResourceType": "vpc-endpoint", "Tags": estate["tags"]}],
    )["VpcEndpoint"]
    assert control["PrivateDnsEnabled"] is True, (
        f"the control endpoint for {ssm} came back with PrivateDnsEnabled="
        f"{control['PrivateDnsEnabled']!r}; the request asked for True"
    )
    assert control["ServiceName"] == ssm, (
        f"the control endpoint reports ServiceName {control['ServiceName']!r}, expected {ssm!r}"
    )


def _estate(ctx, ec2, service_name: str) -> dict:
    """A VPC with DNS on, one subnet in an AZ the service offers, and a 443-from-VPC security group.

    Cleanups are registered immediately after each create, so LIFO tears down endpoint -> sg ->
    subnet -> vpc, which is the only order the ENI dependencies allow.
    """
    tags_ = [{"Key": "Name", "Value": "sim2real-scn-iotvpce"},
             {"Key": "sim2real", "Value": "streaming-and-iot"}]
    cidr = "10.43.0.0/16"
    vpc = ec2.create_vpc(
        CidrBlock=cidr, TagSpecifications=[{"ResourceType": "vpc", "Tags": tags_}]
    )["Vpc"]["VpcId"]
    # ONE teardown for the whole VPC, registered immediately after the create it undoes. It
    # DISCOVERS every endpoint, security group and subnet under the VPC, so nothing created later
    # needs a registration of its own — and must not have one, because LIFO would then run it first.
    ctx.on_cleanup(lambda: _teardown_vpc(ctx, vpc))
    ec2.modify_vpc_attribute(VpcId=vpc, EnableDnsSupport={"Value": True})
    ec2.modify_vpc_attribute(VpcId=vpc, EnableDnsHostnames={"Value": True})

    # Derive the AZ from the intersection of the zones the SERVICE offers and the zones that are
    # available: an interface endpoint service is not present in every zone, and a hardcoded zone
    # name is a per-account alias for a different physical zone in the next account.
    offered = set(ec2.describe_vpc_endpoint_services(
        Filters=[{"Name": "service-name", "Values": [service_name]}]
    )["ServiceDetails"][0]["AvailabilityZones"])
    usable = sorted(
        z["ZoneName"] for z in ec2.describe_availability_zones(
            Filters=[{"Name": "state", "Values": ["available"]}]
        )["AvailabilityZones"] if z["ZoneName"] in offered
    )
    assert usable, (
        f"no available availability zone offers {service_name!r}; offered zones were "
        f"{sorted(offered)!r}"
    )
    subnet = ec2.create_subnet(
        VpcId=vpc, CidrBlock="10.43.1.0/24", AvailabilityZone=usable[0],
        TagSpecifications=[{"ResourceType": "subnet", "Tags": tags_}],
    )["Subnet"]["SubnetId"]
    sg = ec2.create_security_group(
        GroupName=ctx.unique_name("sim2real-scn-iotvpce-"), VpcId=vpc,
        Description="sim2real: HTTPS from inside the VPC to an interface endpoint",
        TagSpecifications=[{"ResourceType": "security-group", "Tags": tags_}],
    )["GroupId"]
    ec2.authorize_security_group_ingress(GroupId=sg, IpPermissions=[{
        "IpProtocol": "tcp", "FromPort": 443, "ToPort": 443,
        "IpRanges": [{"CidrIp": cidr, "Description": "HTTPS from VPC"}],
    }])
    return {"vpc": vpc, "subnet": subnet, "sg": sg, "az": usable[0], "cidr": cidr, "tags": tags_}


def _endpoints_in_vpc(ec2, vpc: str) -> list[str]:
    """Every endpoint in the VPC, paginated — a server-side filter narrows a page, not the result."""
    out: list[str] = []
    token = None
    while True:
        kwargs = {"Filters": [{"Name": "vpc-id", "Values": [vpc]}], "MaxResults": 100}
        if token:
            kwargs["NextToken"] = token
        resp = ec2.describe_vpc_endpoints(**kwargs)
        out.extend(e["VpcEndpointId"] for e in resp.get("VpcEndpoints") or [])
        token = resp.get("NextToken")
        if not token:
            return sorted(out)


def _teardown_vpc(ctx, vpc: str) -> None:
    """Delete everything under the VPC, then the VPC. Raises on a failed or stuck delete.

    The order is forced by the ENI dependency and is why this is ONE function rather than a cleanup
    per resource: an interface endpoint holds an ENI in the subnet and references the security groups,
    so the endpoints go first and their ENIs' disappearance is WAITED for; only then can the
    non-default security groups, the subnets and finally the VPC go. Per-resource registrations pop
    in LIFO order — newest first — which is exactly the wrong order here. Measured on a run of this
    very suite: a security group added to an endpoint AFTER the endpoint was created popped first,
    retried DependencyViolation for its whole budget, and stranded both the group and the VPC.
    """
    ec2 = ctx.client("ec2")
    in_vpc = [{"Name": "vpc-id", "Values": [vpc]}]
    endpoints = [e["VpcEndpointId"]
                 for e in ec2.describe_vpc_endpoints(Filters=in_vpc)["VpcEndpoints"]]
    if endpoints:
        ec2.delete_vpc_endpoints(VpcEndpointIds=endpoints)
    deadline = time.monotonic() + _TEARDOWN_POLL_S
    while time.monotonic() < deadline:
        left = ec2.describe_vpc_endpoints(Filters=in_vpc)["VpcEndpoints"]
        enis = ec2.describe_network_interfaces(Filters=in_vpc)["NetworkInterfaces"]
        if not [e for e in left if e.get("State") != "deleted"] and not enis:
            break
        time.sleep(5.0)
    else:
        raise AssertionError(
            f"endpoints or ENIs in {vpc} were still present after {_TEARDOWN_POLL_S}s"
        )
    for group in ec2.describe_security_groups(Filters=in_vpc)["SecurityGroups"]:
        if group["GroupName"] != "default":
            _retry_delete(lambda gid=group["GroupId"]: ec2.delete_security_group(GroupId=gid),
                          f"security group {group['GroupId']}", "InvalidGroup.NotFound")
    for subnet in ec2.describe_subnets(Filters=in_vpc)["Subnets"]:
        _retry_delete(lambda sid=subnet["SubnetId"]: ec2.delete_subnet(SubnetId=sid),
                      f"subnet {subnet['SubnetId']}", "InvalidSubnetID.NotFound")
    _retry_delete(lambda: ec2.delete_vpc(VpcId=vpc), f"vpc {vpc}", "InvalidVpcID.NotFound")


def _retry_delete(fn, what: str, *not_found: str) -> None:
    """Retry a VPC-scoped delete past DependencyViolation. Raises on exhaustion or any other error."""
    from botocore.exceptions import ClientError

    deadline = time.monotonic() + _TEARDOWN_POLL_S
    while True:
        try:
            fn()
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code in not_found:
                return
            if code != "DependencyViolation" or time.monotonic() > deadline:
                raise RuntimeError(f"could not delete {what}: {code}: {exc}") from exc
            time.sleep(5.0)


def _error(fn) -> tuple[str, str]:
    """The (code, message) fn() raises; raises if the call unexpectedly succeeds."""
    from botocore.exceptions import ClientError

    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError("the call succeeded; real AWS rejects it, so there is no error")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
