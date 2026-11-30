"""asvpce-vpce-duplicate-subnet-ids-collapse-to-one-eni."""

from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "asvpce-vpce-duplicate-subnet-ids-collapse-to-one-eni"
GROUP = "vpc-endpoints"
SERVICES = ['ec2']

@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A subnet named twice in SubnetIds is one subnet: one SubnetId, one ENI, one zonal name.

    CreateVpcEndpoint de-duplicates the subnet list rather than refusing it, unlike an emulator that
    maps list entries to ENIs one-to-one and makes two ENIs for the repeated subnet.
    """
    ec2 = ctx.client("ec2")
    net = _run_network(ctx, ec2)
    assert len(net["subnets"]) >= 2, f"need two subnets in streaming AZs; got {net!r}"
    a, b = net["subnets"][:2]

    dup = _streaming_vpce(ctx, ec2, net, SubnetIds=[a, a])
    got = ec2.describe_vpc_endpoints(VpcEndpointIds=[dup["VpcEndpointId"]])["VpcEndpoints"][0]
    assert got["SubnetIds"] == [a], f"a repeated subnet must collapse to one; SubnetIds {got['SubnetIds']!r}"
    assert len(got["NetworkInterfaceIds"]) == 1, f"one subnet, one ENI; got {got['NetworkInterfaceIds']!r}"
    assert len(got["DnsEntries"]) == 2, f"one regional + one zonal entry; got {got['DnsEntries']!r}"

    two = _streaming_vpce(ctx, ec2, net, SubnetIds=[a, b])
    got = ec2.describe_vpc_endpoints(VpcEndpointIds=[two["VpcEndpointId"]])["VpcEndpoints"][0]
    assert sorted(got["SubnetIds"]) == sorted([a, b]), f"two subnets round-tripped as {got['SubnetIds']!r}"
    assert len(got["NetworkInterfaceIds"]) == 2, f"two subnets, two ENIs; got {got['NetworkInterfaceIds']!r}"
    assert len(got["DnsEntries"]) == 3, f"one regional + two zonal entries; got {got['DnsEntries']!r}"


# ===== helpers =====
def _error_code(fn) -> str:
    """The AWS error code fn() raises. RAISES when the call succeeds: real AWS rejects it."""
    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"]
    raise AssertionError("the call SUCCEEDED; real AWS rejects it, so there is no error code")


def _absent_code(fn) -> str:
    """The error code fn() raises, or "<succeeded>" when it succeeds -- for asserting an ABSENCE."""
    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"]
    return "<succeeded>"


def _tagspec(resource_type: str, name: str) -> list[dict]:
    """Tag at CREATE, in the same call: an id-only EC2 resource is findable by its tags only."""
    return [{"ResourceType": resource_type,
             "Tags": [{"Key": "sim2real", "Value": "asvpce"}, {"Key": "Name", "Value": name}]}]


def _teardown(fn, *, timeout_s: float = 300.0) -> None:
    """Run one delete for on_cleanup: retry a dependency that is still draining, else raise."""
    deadline = time.monotonic() + timeout_s
    while True:
        try:
            fn()
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if "NotFound" in code or code == "NoSuchEntity":
                return
            retryable = code in ("DependencyViolation", "InvalidNetworkInterface.InUse",
                                 "ResourceInUseException", "ConcurrentModificationException")
            if not retryable or time.monotonic() > deadline:
                raise
        time.sleep(5.0)


def _poll(probe, predicate, *, timeout_s: float = 120.0, interval_s: float = 3.0,
          description: str = "condition"):
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if predicate(last):
            return last
        time.sleep(interval_s)
    raise AssertionError(f"{description} not met within {timeout_s}s. Last result: {last!r}")


def _service_name(ctx) -> str:
    return f"com.amazonaws.{ctx.region}.appstream.streaming"


def _service_azs(ec2, service: str) -> list[str]:
    """The AZs the streaming endpoint service is offered in, from the service catalogue itself."""
    details = ec2.describe_vpc_endpoint_services(ServiceNames=[service])["ServiceDetails"]
    assert len(details) == 1, f"expected one catalogue entry for {service!r}; got {details!r}"
    return sorted(details[0]["AvailabilityZones"])


def _run_network(ctx, ec2) -> dict:
    """The run's shared VPC (ctx.network()), its subnets in AZs the streaming service serves, and
    that VPC's default security group."""
    shared = ctx.network()
    vpc = shared.vpc_id
    azs = _service_azs(ec2, _service_name(ctx))
    subnets = [(az, shared.subnets[az]) for az in shared.availability_zones if az in azs]
    assert subnets, f"the run's VPC {vpc} has no subnet in a streaming-service AZ {azs!r}"
    sgs = ec2.describe_security_groups(Filters=[{"Name": "vpc-id", "Values": [vpc]},
                                                {"Name": "group-name", "Values": ["default"]}])["SecurityGroups"]
    assert len(sgs) == 1, f"VPC {vpc} must have one default security group; got {sgs!r}"
    return {"vpc": vpc, "subnets": [s for _, s in subnets],
            "azs": [az for az, _ in subnets], "sg": sgs[0]["GroupId"]}


def _own_network(ctx, ec2, cidr: str, *, dns_hostnames: bool = True) -> dict:
    """A tagged VPC of our own with one subnet in a streaming-service AZ (deleted last)."""
    vpc = ec2.create_vpc(CidrBlock=cidr,
                         TagSpecifications=_tagspec("vpc", ctx.unique_name("sim2real-asvpce-vpc-")))["Vpc"]["VpcId"]
    ctx.on_cleanup(lambda: _teardown(lambda: ec2.delete_vpc(VpcId=vpc)))
    if dns_hostnames:
        ec2.modify_vpc_attribute(VpcId=vpc, EnableDnsHostnames={"Value": True})
    az = _service_azs(ec2, _service_name(ctx))[0]
    sub = ec2.create_subnet(VpcId=vpc, CidrBlock=cidr, AvailabilityZone=az,
                            TagSpecifications=_tagspec("subnet", ctx.unique_name("sim2real-asvpce-sn-")))
    subnet = sub["Subnet"]["SubnetId"]
    ctx.on_cleanup(lambda: _teardown(lambda: ec2.delete_subnet(SubnetId=subnet)))
    sgs = ec2.describe_security_groups(Filters=[{"Name": "vpc-id", "Values": [vpc]},
                                                {"Name": "group-name", "Values": ["default"]}])["SecurityGroups"]
    assert len(sgs) == 1, f"a new VPC gets exactly one default security group; {vpc} reports {sgs!r}"
    return {"vpc": vpc, "subnets": [subnet], "azs": [az], "sg": sgs[0]["GroupId"]}


def _vpce_state(ec2, vpce: str) -> str:
    """The endpoint's state. A deleted endpoint describes as `deleted` for a while and then drops out
    of DescribeVpcEndpoints altogether, so for an endpoint this check created, absent IS deleted."""
    found = ec2.describe_vpc_endpoints(Filters=[{"Name": "vpc-endpoint-id", "Values": [vpce]}])["VpcEndpoints"]
    return found[0]["State"] if found else "deleted"


#: An Interface endpoint takes about two minutes from `deleting` to `deleted` (measured 121 s); its
#: ENI is released only then. Declared here so the suite budget follows the wait.
_VPCE_DELETE_DEADLINE_S = 420.0


def _delete_vpce_and_wait(ec2, vpce: str, *, timeout_s: float = _VPCE_DELETE_DEADLINE_S) -> str:
    """Delete one endpoint and poll until it is deleted (its ENI is only released then)."""
    ec2.delete_vpc_endpoints(VpcEndpointIds=[vpce])
    return _poll(lambda: _vpce_state(ec2, vpce), lambda s: s == "deleted",
                 timeout_s=timeout_s, interval_s=10.0, description=f"endpoint {vpce} deleted")


def _streaming_vpce(ctx, ec2, net: dict, *, private_dns: bool | None = False, wait_on_delete: bool = False,
                    sg: str | None = None, **extra) -> dict:
    """An Interface endpoint for the AppStream STREAMING service, tagged at create.

    Private DNS is OFF unless asked for: the run's VPC is shared by concurrent checks, and only one
    endpoint per VPC may own the service's private DNS name. `wait_on_delete` makes the cleanup wait
    for `deleted`, which a VPC of our own needs before its subnet can go.
    """
    kwargs = {"VpcId": net["vpc"], "ServiceName": _service_name(ctx), "VpcEndpointType": "Interface",
              "SubnetIds": net["subnets"][:1],
              "TagSpecifications": _tagspec("vpc-endpoint", ctx.unique_name("sim2real-asvpce-vpce-"))}
    if private_dns is not None:  # None = omit the flag and take the service default
        kwargs["PrivateDnsEnabled"] = private_dns
    if sg is not None:
        kwargs["SecurityGroupIds"] = [sg]
    kwargs.update(extra)
    ep = ec2.create_vpc_endpoint(**kwargs)["VpcEndpoint"]
    vpce = ep["VpcEndpointId"]

    def _net() -> None:
        if wait_on_delete:
            _delete_vpce_and_wait(ec2, vpce)
        else:
            _teardown(lambda: ec2.delete_vpc_endpoints(VpcEndpointIds=[vpce]))

    ctx.on_cleanup(_net)
    return ep


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
