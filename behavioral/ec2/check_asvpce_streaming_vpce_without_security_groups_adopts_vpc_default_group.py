"""asvpce-streaming-vpce-without-security-groups-adopts-vpc-default-group."""

from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "asvpce-streaming-vpce-without-security-groups-adopts-vpc-default-group"
GROUP = "vpc-endpoints"
SERVICES = ['ec2']

@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """An Interface endpoint created with no SecurityGroupIds is placed in the VPC's default group, on the
    endpoint and on its ENI, and with PrivateDnsEnabled=false its DnsEntries hold only the regional and
    zonal names."""
    ec2 = ctx.client("ec2")
    net = _own_network(ctx, ec2, "10.94.0.0/26", dns_hostnames=False)
    ep = _streaming_vpce(ctx, ec2, net, wait_on_delete=True)
    vpce = ep["VpcEndpointId"]
    assert ep["Groups"] == [{"GroupId": net["sg"], "GroupName": "default"}], (
        f"the create response must place the endpoint in the default group {net['sg']!r}; got {ep['Groups']!r}")
    got = ec2.describe_vpc_endpoints(VpcEndpointIds=[vpce])["VpcEndpoints"][0]
    assert got["Groups"] == [{"GroupId": net["sg"], "GroupName": "default"}], (
        f"DescribeVpcEndpoints must report the default group {net['sg']!r}; got {got['Groups']!r}")
    assert got["PrivateDnsEnabled"] is False, f"PrivateDnsEnabled=false round-tripped as {got['PrivateDnsEnabled']!r}"
    assert len(got["DnsEntries"]) == 2, (
        f"without private DNS only the regional and one zonal entry exist; got {got['DnsEntries']!r}")
    assert len(got["NetworkInterfaceIds"]) == 1, f"one subnet, one ENI; got {got['NetworkInterfaceIds']!r}"
    eni = _poll(lambda: ec2.describe_network_interfaces(
                    Filters=[{"Name": "network-interface-id", "Values": got["NetworkInterfaceIds"]}])["NetworkInterfaces"],
                lambda r: len(r) == 1, timeout_s=120.0, description="endpoint ENI describable")[0]
    assert [g["GroupId"] for g in eni["Groups"]] == [net["sg"]], (
        f"the endpoint's ENI must sit in the default group {net['sg']!r}; it sits in {eni['Groups']!r}")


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
    """Tag at CREATE, in the same call: an id-only EC2 resource is found for cleanup by its tag only."""
    return [{"ResourceType": resource_type,
             "Tags": [{"Key": "sim2real", "Value": "asvpce"}, {"Key": "Name", "Value": name}]}]


def _teardown(fn, what: str, *, timeout_s: float = 300.0) -> None:
    """Run one delete for on_cleanup: retry a dependency that is still draining, never raise."""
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
                raise RuntimeError(f"{what}: {code}: {exc}") from exc
        except Exception as exc:  # noqa: BLE001 - a teardown must not mask the verdict
            raise RuntimeError(f"{what}: {type(exc).__name__}: {exc}") from exc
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
            try:
                _delete_vpce_and_wait(ec2, vpce)
            except Exception as exc:  # noqa: BLE001 - a teardown must not mask the verdict
                teardown_code = (getattr(exc, "response", None) or {}).get("Error", {}).get("Code", "")
                if (
                    teardown_code not in ("InvalidVpcEndpointId.NotFound",)
                    and not any(t in teardown_code for t in ("NotFound", "NoSuch", "NonExistent", "DoesNotExist"))
                ):
                    raise RuntimeError(
                        f"endpoint {vpce}: {type(exc).__name__}: {exc}"
                    ) from exc
        else:
            _teardown(lambda: ec2.delete_vpc_endpoints(VpcEndpointIds=[vpce]), f"endpoint {vpce}")

    ctx.on_cleanup(_net)
    return ep


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
