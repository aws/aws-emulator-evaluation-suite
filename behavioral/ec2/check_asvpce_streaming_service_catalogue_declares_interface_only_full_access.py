"""asvpce-streaming-service-catalogue-declares-interface-only-full-access."""

from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "asvpce-streaming-service-catalogue-declares-interface-only-full-access"
GROUP = "vpc-endpoints"
SERVICES = ['ec2']

@tags("axis:happy-path", "cap:c5", "concern:representation", "plane:control")
def run(ctx) -> None:
    """The AppStream streaming endpoint-service entry is Interface-only, owned by amazon, with no acceptance
    step, no endpoint-policy support, a private DNS name and real AZs of this region, and it also appears
    in the unfiltered paginated catalogue."""
    ec2 = ctx.client("ec2")
    svc_name = _service_name(ctx)
    details = ec2.describe_vpc_endpoint_services(ServiceNames=[svc_name])["ServiceDetails"]
    assert [d["ServiceName"] for d in details] == [svc_name], f"named lookup returned {details!r}"
    d = details[0]
    assert d["ServiceType"] == [{"ServiceType": "Interface"}], f"ServiceType {d['ServiceType']!r}"
    assert d["Owner"] == "amazon", f"Owner {d['Owner']!r}"
    assert d["AcceptanceRequired"] is False, f"AcceptanceRequired {d['AcceptanceRequired']!r}"
    assert d["VpcEndpointPolicySupported"] is False, f"VpcEndpointPolicySupported {d['VpcEndpointPolicySupported']!r}"
    assert d["ManagesVpcEndpoints"] is False, f"ManagesVpcEndpoints {d['ManagesVpcEndpoints']!r}"
    assert d.get("ServiceRegion") == ctx.region, f"ServiceRegion {d.get('ServiceRegion')!r}"
    assert len(d.get("PrivateDnsNames") or []) >= 1, f"no private DNS names advertised: {d!r}"
    region_azs = {z["ZoneName"] for z in ec2.describe_availability_zones()["AvailabilityZones"]}
    assert d["AvailabilityZones"] and set(d["AvailabilityZones"]) <= region_azs, (
        f"the service AZs {d['AvailabilityZones']!r} must be a non-empty subset of {sorted(region_azs)!r}")

    names, token = [], None
    while True:
        page = ec2.describe_vpc_endpoint_services(**({"NextToken": token} if token else {}))
        names += page.get("ServiceNames") or []
        token = page.get("NextToken")
        if not token:
            break
    assert svc_name in names, f"{svc_name!r} is missing from the paginated catalogue ({len(names)} names)"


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


def _default_network(ctx, ec2) -> dict:
    """The account's shared network, one network subnet in an AZ the streaming service serves, and the
    VPC's default security group."""
    vpcs = ec2.describe_vpcs(Filters=[{"Name": "vpc-id", "Values": [ctx.network().vpc_id]}])["Vpcs"]
    assert len(vpcs) == 1, f"the shared network must resolve to exactly one VPC; describe_vpcs found {vpcs!r}"
    vpc = vpcs[0]["VpcId"]
    azs = _service_azs(ec2, _service_name(ctx))
    subnets = sorted(
        (s for s in ec2.describe_subnets(Filters=[{"Name": "vpc-id", "Values": [vpc]},
                                                  {"Name": "subnet-id", "Values": ctx.network().subnet_ids}])["Subnets"]
         if s["AvailabilityZone"] in azs),
        key=lambda s: s["AvailabilityZone"])
    assert subnets, f"shared network {vpc} has no network subnet in a streaming-service AZ {azs!r}"
    sgs = ec2.describe_security_groups(Filters=[{"Name": "vpc-id", "Values": [vpc]},
                                                {"Name": "group-name", "Values": ["default"]}])["SecurityGroups"]
    assert len(sgs) == 1, f"shared network {vpc} must have one default security group; got {sgs!r}"
    return {"vpc": vpc, "subnets": [s["SubnetId"] for s in subnets],
            "azs": [s["AvailabilityZone"] for s in subnets], "sg": sgs[0]["GroupId"]}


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
