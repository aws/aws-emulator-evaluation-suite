"""service-owned-endpoint-zone-reads-rejected-with-access-denied."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "service-owned-endpoint-zone-reads-rejected-with-access-denied"
GROUP = "private-dns"
SERVICES = ["ec2", "route53"]

_SERVICE = "sqs"
_ZONE_OWNER = "vpce.amazonaws.com"
_TAG = [{"Key": "purpose", "Value": "endpoint-zone-reads"}]
_DENIED = " is not authorized to access this resource"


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


def _refusal(fn) -> tuple:
    """(Error.Code, Error.Message) the call raises; an unexpected success fails the check."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected the call to be refused, but it returned {str(result)[:300]!r}")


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
    "axis:rejection",
    "cap:c2",
    "concern:negative-classes",
    "plane:control",
)
def run(ctx) -> None:
    """The zone Route 53 lists for an interface endpoint's private DNS belongs to the service:
    GetHostedZone and ListResourceRecordSets on it are refused with AccessDenied, while the
    caller's own private zone in the same VPC reads back.

    Reference: https://docs.aws.amazon.com/vpc/latest/privatelink/privatelink-access-aws-services.html
    Reference: https://docs.aws.amazon.com/Route53/latest/APIReference/API_ListHostedZonesByVPC.html
    """
    ec2 = ctx.client("ec2")
    r53 = ctx.client("route53")
    service_name = f"com.amazonaws.{ctx.region}.{_SERVICE}"

    detail = ec2.describe_vpc_endpoint_services(ServiceNames=[service_name])["ServiceDetails"][0]
    assert detail["ServiceName"] == service_name, f"described {detail['ServiceName']!r}"
    available = {
        z["ZoneName"]
        for z in ec2.describe_availability_zones(
            Filters=[{"Name": "state", "Values": ["available"]}]
        )["AvailabilityZones"]
    }
    usable = sorted(available & set(detail["AvailabilityZones"]))
    assert usable, f"no available zone among the service's {detail['AvailabilityZones']!r}"

    vpc_id = ec2.create_vpc(
        CidrBlock="10.63.0.0/16",
        TagSpecifications=[{"ResourceType": "vpc", "Tags": _TAG + [
            {"Key": "Name", "Value": ctx.unique_name("vpce-zread-")}]}],
    )["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_vpc(VpcId=vpc_id), "InvalidVpcID.NotFound"))
    assert vpc_id.startswith("vpc-"), f"CreateVpc returned id {vpc_id!r}"
    ec2.modify_vpc_attribute(VpcId=vpc_id, EnableDnsSupport={"Value": True})
    ec2.modify_vpc_attribute(VpcId=vpc_id, EnableDnsHostnames={"Value": True})
    subnet_id = ec2.create_subnet(
        VpcId=vpc_id,
        CidrBlock="10.63.1.0/24",
        AvailabilityZone=usable[0],
        TagSpecifications=[{"ResourceType": "subnet", "Tags": _TAG}],
    )["Subnet"]["SubnetId"]
    ctx.on_cleanup(lambda: _delete_subnet(ec2, subnet_id))
    assert subnet_id.startswith("subnet-"), f"CreateSubnet returned id {subnet_id!r}"

    own_name = ctx.unique_name("own-zone-").lower() + ".example.test"
    own_id = r53.create_hosted_zone(
        Name=own_name,
        CallerReference=ctx.unique_name("own-zone-ref-"),
        VPC={"VPCRegion": ctx.region, "VPCId": vpc_id},
        HostedZoneConfig={"Comment": "caller private zone", "PrivateZone": True},
    )["HostedZone"]["Id"].split("/")[-1]
    ctx.on_cleanup(_teardown(lambda: r53.delete_hosted_zone(Id=own_id), "NoSuchHostedZone"))
    assert own_id.startswith("Z"), f"CreateHostedZone returned id {own_id!r}"
    r53.change_tags_for_resource(ResourceType="hostedzone", ResourceId=own_id, AddTags=_TAG)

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
    state = _poll(
        lambda: _endpoint_state(ec2, endpoint_id),
        lambda s: s not in ("pending", "pendingacceptance"),
        "endpoint leaving pending",
        ctx,
    )
    assert state == "available", f"endpoint settled in state {state!r}, expected 'available'"

    want = f"{detail['PrivateDnsName']}."
    zones = _poll(
        lambda: _service_zones(r53, vpc_id, ctx.region),
        lambda z: want in z,
        f"a service-owned zone named {want!r}",
        ctx,
    )
    service_zone = zones[want]["HostedZoneId"]
    assert re.fullmatch(r"Z[A-Z0-9]+", service_zone), (
        f"service-owned zone listed with id {service_zone!r}, not a hosted-zone id"
    )
    assert service_zone != own_id, "the service zone and the caller's zone share an id"

    own = r53.get_hosted_zone(Id=own_id)
    own_vpcs = {v["VPCId"] for v in own["VPCs"]}
    assert own_vpcs == {vpc_id}, f"own zone reads back VPCs {sorted(own_vpcs)!r}"
    own_sets = r53.list_resource_record_sets(HostedZoneId=own_id)["ResourceRecordSets"]
    own_types = sorted(r["Type"] for r in own_sets)
    assert own_types == ["NS", "SOA"], f"own zone record types {own_types!r}"

    for op, call in (
        ("GetHostedZone", lambda: r53.get_hosted_zone(Id=service_zone)),
        ("ListResourceRecordSets", lambda: r53.list_resource_record_sets(HostedZoneId=service_zone)),
    ):
        code, message = _refusal(call)
        assert code == "AccessDenied", f"{op} on the service zone gave code {code!r}"
        assert message.startswith("User: ") and message.endswith(_DENIED), (
            f"{op} on the service zone gave message {message!r}"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
