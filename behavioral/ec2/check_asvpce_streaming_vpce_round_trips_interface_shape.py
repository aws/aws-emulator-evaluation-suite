"""asvpce-streaming-vpce-round-trips-interface-shape."""

from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "asvpce-streaming-vpce-round-trips-interface-shape"
GROUP = "vpc-endpoints"
SERVICES = ['ec2']

@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """An Interface endpoint for the AppStream streaming service round-trips its declared shape.

    An omitted PrivateDnsEnabled defaults to true for an AWS service, joining the private DNS names
    to the regional and zonal entries; the subnet, security group, ENI count and terminal state round-trip as given.
    """
    ec2 = ctx.client("ec2")
    net = _own_network(ctx, ec2, "10.91.0.0/26")
    sg_name = ctx.unique_name("sim2real-asvpce-sg-")
    sg = ec2.create_security_group(VpcId=net["vpc"], GroupName=sg_name, Description="sim2real asvpce",
                                   TagSpecifications=_tagspec("security-group", sg_name))["GroupId"]
    ctx.on_cleanup(lambda: _teardown(lambda: ec2.delete_security_group(GroupId=sg), f"sg {sg}"))
    name = ctx.unique_name("sim2real-asvpce-vpce-")
    ep = _streaming_vpce(ctx, ec2, net, private_dns=None, sg=sg, wait_on_delete=True,
                         TagSpecifications=_tagspec("vpc-endpoint", name))
    vpce = ep["VpcEndpointId"]

    got = _poll(lambda: ec2.describe_vpc_endpoints(VpcEndpointIds=[vpce])["VpcEndpoints"][0],
                lambda e: e["State"] == "available", timeout_s=240.0, interval_s=5.0,
                description=f"endpoint {vpce} available")
    assert (got["VpcEndpointType"], got["ServiceName"], got["VpcId"]) == (
        "Interface", _service_name(ctx), net["vpc"]), f"endpoint identity round-tripped as {got!r}"
    assert got["SubnetIds"] == net["subnets"], f"SubnetIds {got['SubnetIds']!r} != {net['subnets']!r}"
    assert got["Groups"] == [{"GroupId": sg, "GroupName": sg_name}], f"Groups round-tripped as {got['Groups']!r}"
    assert got["PrivateDnsEnabled"] is True, (
        f"an omitted PrivateDnsEnabled must default to true for an AWS service; got {got['PrivateDnsEnabled']!r}")
    assert got["RouteTableIds"] == [], f"an Interface endpoint has no route tables; got {got['RouteTableIds']!r}"
    assert got["RequesterManaged"] is False, f"RequesterManaged is {got['RequesterManaged']!r}"
    assert len(got["NetworkInterfaceIds"]) == len(net["subnets"]), (
        f"one ENI per subnet; got {got['NetworkInterfaceIds']!r}")
    tags_ = {t["Key"]: t["Value"] for t in got.get("Tags") or []}
    assert tags_ == {"sim2real": "asvpce", "Name": name}, f"create-time tags round-tripped as {tags_!r}"

    svc = ec2.describe_vpc_endpoint_services(ServiceNames=[_service_name(ctx)])["ServiceDetails"][0]
    private_names = [p["PrivateDnsName"] for p in svc.get("PrivateDnsNames") or []]
    assert private_names, f"the service catalogue advertises no private DNS names: {svc!r}"
    dns = [d["DnsName"] for d in got["DnsEntries"]]
    want_count = 1 + len(net["subnets"]) + len(private_names)
    assert len(dns) == want_count, (
        f"a private-DNS endpoint carries a regional entry, one zonal entry per subnet and one entry per "
        f"advertised private name ({want_count}); it carries {dns!r}")
    assert sorted(set(dns) & set(private_names)) == sorted(private_names), (
        f"every advertised private name {private_names!r} must be among the DnsEntries {dns!r}")
    zonal = [d for d in dns if d.startswith(vpce + "-") and d.split(".")[0].endswith(net["azs"][0])]
    assert len(zonal) == 1, f"exactly one zonal entry for {net['azs'][0]!r} expected among {dns!r}"


def _tagspec(resource_type: str, name: str) -> list[dict]:
    """Tag at CREATE, in the same call."""
    return [{"ResourceType": resource_type,
             "Tags": [{"Key": "sim2real", "Value": "asvpce"}, {"Key": "Name", "Value": name}]}]


def _teardown(fn, what: str, *, timeout_s: float = 300.0) -> None:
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
                raise RuntimeError(f"could not delete {what}: {code}") from exc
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


def _own_network(ctx, ec2, cidr: str, *, dns_hostnames: bool = True) -> dict:
    """A tagged VPC of our own with one subnet in a streaming-service AZ (deleted last)."""
    vpc = ec2.create_vpc(CidrBlock=cidr,
                         TagSpecifications=_tagspec("vpc", ctx.unique_name("sim2real-asvpce-vpc-")))["Vpc"]["VpcId"]
    ctx.on_cleanup(lambda: _teardown(lambda: ec2.delete_vpc(VpcId=vpc), f"vpc {vpc}"))
    if dns_hostnames:
        ec2.modify_vpc_attribute(VpcId=vpc, EnableDnsHostnames={"Value": True})
    az = _service_azs(ec2, _service_name(ctx))[0]
    sub = ec2.create_subnet(VpcId=vpc, CidrBlock=cidr, AvailabilityZone=az,
                            TagSpecifications=_tagspec("subnet", ctx.unique_name("sim2real-asvpce-sn-")))
    subnet = sub["Subnet"]["SubnetId"]
    ctx.on_cleanup(lambda: _teardown(lambda: ec2.delete_subnet(SubnetId=subnet), f"subnet {subnet}"))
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

    Private DNS is OFF unless asked for: the default VPC is shared by concurrent runs, and only one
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
            _teardown(lambda: ec2.delete_vpc_endpoints(VpcEndpointIds=[vpce]), f"endpoint {vpce}")

    ctx.on_cleanup(_net)
    return ep


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
