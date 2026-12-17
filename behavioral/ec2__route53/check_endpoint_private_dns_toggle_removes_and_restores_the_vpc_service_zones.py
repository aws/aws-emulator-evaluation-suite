"""endpoint-private-dns-toggle-removes-and-restores-the-vpc-service-zones."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "endpoint-private-dns-toggle-removes-and-restores-the-vpc-service-zones"
GROUP = "private-dns"
SERVICES = ["ec2", "route53"]

_SERVICE = "sqs"
_ZONE_OWNER = "vpce.amazonaws.com"
_TAG = [{"Key": "purpose", "Value": "endpoint-dns-toggle"}]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _vpc_zones(r53, vpc_id: str, region: str) -> list:
    """Every zone summary Route 53 lists as associated with the VPC."""
    out: list = []
    kwargs = {"VPCId": vpc_id, "VPCRegion": region}
    for _ in range(20):
        page = r53.list_hosted_zones_by_vpc(**kwargs)
        out.extend(page["HostedZoneSummaries"])
        if not page.get("NextToken"):
            return out
        kwargs["NextToken"] = page["NextToken"]
    raise AssertionError("ListHostedZonesByVPC still paging after 20 pages")


def _service_zones(r53, vpc_id: str, region: str) -> dict:
    return {
        z["Name"]: z
        for z in _vpc_zones(r53, vpc_id, region)
        if z.get("Owner", {}).get("OwningService") == _ZONE_OWNER
    }


def _poll(read, done, what: str, ctx, cap_s: float = 300.0):
    left = ctx.time_left()
    cap = cap_s if left is None else max(5.0, min(cap_s, left - 150))
    deadline = time.monotonic() + cap
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached after {cap:.0f} s; last read {value!r}")
        time.sleep(2)


def _endpoint_state(ec2, endpoint_id: str) -> str:
    try:
        found = ec2.describe_vpc_endpoints(VpcEndpointIds=[endpoint_id])["VpcEndpoints"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "InvalidVpcEndpointId.NotFound":
            return "deleted"
        raise
    return found[0]["State"].lower() if found else "deleted"


def _delete_endpoint(ec2, endpoint_id: str) -> None:
    ec2.delete_vpc_endpoints(VpcEndpointIds=[endpoint_id])
    deadline = time.monotonic() + 300
    while _endpoint_state(ec2, endpoint_id) != "deleted":
        if time.monotonic() > deadline:
            raise AssertionError("endpoint not deleted 300 s after its delete")
        time.sleep(2)


def _settle(ec2, endpoint_id: str, ctx) -> dict:
    """The endpoint once it leaves pending; it must settle available."""
    state = _poll(
        lambda: _endpoint_state(ec2, endpoint_id),
        lambda s: s not in ("pending", "pendingacceptance"),
        "endpoint leaving pending",
        ctx,
    )
    assert state == "available", f"endpoint settled in state {state!r}, expected 'available'"
    return ec2.describe_vpc_endpoints(VpcEndpointIds=[endpoint_id])["VpcEndpoints"][0]


def _delete_subnet(ec2, subnet_id: str) -> None:
    """Endpoint interfaces can outlive the endpoint briefly; wait them out with backoff."""
    delay = 2.0
    for attempt in range(10):
        try:
            ec2.delete_subnet(SubnetId=subnet_id)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "InvalidSubnetID.NotFound":
                return
            if code != "DependencyViolation" or attempt == 9:
                raise
        time.sleep(delay)
        delay = min(delay * 2, 30.0)


@tags(
    "axis:happy-path",
    "cap:c2",
    "concern:representation",
    "plane:control",
)
def run(ctx) -> None:
    """Turning private DNS off on an interface endpoint removes its service-owned zones from the
    VPC's Route 53 zone list, and turning it back on lists one zone per private DNS name again.

    Reference: https://docs.aws.amazon.com/vpc/latest/privatelink/privatelink-access-aws-services.html
    Reference: https://docs.aws.amazon.com/Route53/latest/APIReference/API_ListHostedZonesByVPC.html
    """
    ec2 = ctx.client("ec2")
    r53 = ctx.client("route53")
    service_name = f"com.amazonaws.{ctx.region}.{_SERVICE}"

    detail = ec2.describe_vpc_endpoint_services(ServiceNames=[service_name])["ServiceDetails"][0]
    assert detail["ServiceName"] == service_name, f"described {detail['ServiceName']!r}"
    want = {f"{p['PrivateDnsName']}." for p in detail["PrivateDnsNames"]}
    assert want, f"{service_name!r} lists no private DNS names"
    available = {
        z["ZoneName"]
        for z in ec2.describe_availability_zones(
            Filters=[{"Name": "state", "Values": ["available"]}]
        )["AvailabilityZones"]
    }
    usable = sorted(available & set(detail["AvailabilityZones"]))
    assert usable, f"no available zone among the service's {detail['AvailabilityZones']!r}"

    vpc_id = ec2.create_vpc(
        CidrBlock="10.64.0.0/16",
        TagSpecifications=[{"ResourceType": "vpc", "Tags": _TAG + [
            {"Key": "Name", "Value": ctx.unique_name("vpce-dns-toggle-")}]}],
    )["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_vpc(VpcId=vpc_id), "InvalidVpcID.NotFound"))
    assert vpc_id.startswith("vpc-"), f"CreateVpc returned id {vpc_id!r}"
    ec2.modify_vpc_attribute(VpcId=vpc_id, EnableDnsSupport={"Value": True})
    ec2.modify_vpc_attribute(VpcId=vpc_id, EnableDnsHostnames={"Value": True})
    subnet_id = ec2.create_subnet(
        VpcId=vpc_id,
        CidrBlock="10.64.1.0/24",
        AvailabilityZone=usable[0],
        TagSpecifications=[{"ResourceType": "subnet", "Tags": _TAG}],
    )["Subnet"]["SubnetId"]
    ctx.on_cleanup(lambda: _delete_subnet(ec2, subnet_id))
    assert subnet_id.startswith("subnet-"), f"CreateSubnet returned id {subnet_id!r}"

    endpoint_id = ec2.create_vpc_endpoint(
        VpcEndpointType="Interface",
        VpcId=vpc_id,
        ServiceName=service_name,
        SubnetIds=[subnet_id],
        PrivateDnsEnabled=True,
        TagSpecifications=[{"ResourceType": "vpc-endpoint", "Tags": _TAG}],
    )["VpcEndpoint"]["VpcEndpointId"]
    ctx.on_cleanup(lambda: _delete_endpoint(ec2, endpoint_id))
    assert endpoint_id.startswith("vpce-"), f"CreateVpcEndpoint returned id {endpoint_id!r}"
    _settle(ec2, endpoint_id, ctx)
    first = _poll(
        lambda: _service_zones(r53, vpc_id, ctx.region),
        lambda z: set(z) == want,
        "service-owned zones listed with private DNS on",
        ctx,
    )

    ec2.modify_vpc_endpoint(VpcEndpointId=endpoint_id, PrivateDnsEnabled=False)
    off = _settle(ec2, endpoint_id, ctx)
    assert off["PrivateDnsEnabled"] is False, f"PrivateDnsEnabled read {off['PrivateDnsEnabled']!r}"
    gone = _poll(
        lambda: _service_zones(r53, vpc_id, ctx.region),
        lambda z: z == {},
        "service-owned zones leaving the VPC with private DNS off",
        ctx,
    )
    assert gone == {}, f"zones listed with private DNS off: {sorted(gone)!r}"
    names_off = {e["DnsName"] for e in off["DnsEntries"]}
    stale = sorted(names_off & {n[:-1] for n in want})
    assert not stale, f"DNS entries still name private DNS names {stale!r}"

    ec2.modify_vpc_endpoint(VpcEndpointId=endpoint_id, PrivateDnsEnabled=True)
    on = _settle(ec2, endpoint_id, ctx)
    assert on["PrivateDnsEnabled"] is True, f"PrivateDnsEnabled read {on['PrivateDnsEnabled']!r}"
    again = _poll(
        lambda: _service_zones(r53, vpc_id, ctx.region),
        lambda z: set(z) == want,
        "service-owned zones listed again with private DNS on",
        ctx,
    )
    assert set(again) == set(first), f"zones relisted as {sorted(again)!r}, first {sorted(first)!r}"
    assert all(z["Owner"] == {"OwningService": _ZONE_OWNER} for z in again.values()), (
        f"relisted zone owners {[z['Owner'] for z in again.values()]!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
