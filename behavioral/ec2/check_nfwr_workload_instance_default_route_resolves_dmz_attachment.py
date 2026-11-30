"""nfwr-workload-instance-default-route-resolves-dmz-attachment."""

from __future__ import annotations

import sys
import time

from behavioral_harness import tags

CHECK = "nfwr-workload-instance-default-route-resolves-dmz-attachment"
GROUP = "egress-derivation"
SERVICES = ["ec2"]


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Following a workload instance's subnet route table to its transit gateway, the attachment's
    associated TGW route table and that table's 0.0.0.0/0 route resolves to the DMZ VPC attachment
    (resource 10.2.0.0/16), each hop derived from the previous answer.
    """
    ec2 = ctx.client("ec2")
    tag = ctx.unique_name("sim2real-nfwr-chain-")
    (az,) = _azs(ec2, 1)
    wl_vpc = _vpc(ctx, ec2, "10.1.0.0/16", tag + "-workload")
    dmz_vpc = _vpc(ctx, ec2, "10.2.0.0/16", tag + "-dmz")
    wl_sub = _subnet(ctx, ec2, wl_vpc, "10.1.0.0/24", az, tag + "-workload")
    dmz_sub = _subnet(ctx, ec2, dmz_vpc, "10.2.0.0/24", az, tag + "-dmz")
    wl_rt = _route_table(ctx, ec2, wl_vpc, wl_sub, tag + "-workload")

    tgw = _tgw(ctx, ec2, tag)
    trt = _tgw_rt(ctx, ec2, tgw, tag)
    wl_att = _attach(ctx, ec2, tgw, wl_vpc, [wl_sub], tag + "-workload")
    dmz_att = _attach(ctx, ec2, tgw, dmz_vpc, [dmz_sub], tag + "-dmz")
    for att in (wl_att, dmz_att):
        ec2.associate_transit_gateway_route_table(TransitGatewayRouteTableId=trt,
                                                  TransitGatewayAttachmentId=att)
    for cidr, att in (("0.0.0.0/0", dmz_att), ("10.1.0.0/16", wl_att), ("10.2.0.0/16", dmz_att)):
        ec2.create_transit_gateway_route(DestinationCidrBlock=cidr, TransitGatewayRouteTableId=trt,
                                         TransitGatewayAttachmentId=att)
    ec2.create_route(RouteTableId=wl_rt, DestinationCidrBlock="0.0.0.0/0", TransitGatewayId=tgw)

    image = _al2023_image(ec2)
    iid = ec2.run_instances(ImageId=image, InstanceType="t3.micro", MinCount=1, MaxCount=1,
                            SubnetId=wl_sub, TagSpecifications=_name(tag, "instance"))[
        "Instances"][0]["InstanceId"]
    ctx.on_cleanup(lambda: _terminate(ec2, iid))

    # Hop 1: the instance's placement. DescribeInstances is eventually consistent right after
    # RunInstances (InvalidInstanceID.NotFound for a few seconds), so poll to visibility.
    inst = _poll(lambda: _instance(ec2, iid), lambda i: i is not None,
                 description=f"instance {iid} visible")
    subnet_id, vpc_id = inst["SubnetId"], inst["VpcId"]
    assert (subnet_id, vpc_id) == (wl_sub, wl_vpc), f"instance placed in {(subnet_id, vpc_id)!r}"
    assert inst.get("PublicIpAddress") is None, (
        f"an instance in a subnet without public mapping got {inst.get('PublicIpAddress')!r}")

    # Hop 2: subnet -> its explicitly associated table -> the default route's gateway.
    tables = ec2.describe_route_tables(
        Filters=[{"Name": "association.subnet-id", "Values": [subnet_id]}])["RouteTables"]
    assert [t["RouteTableId"] for t in tables] == [wl_rt], (
        f"subnet {subnet_id} resolved to {[t['RouteTableId'] for t in tables]!r}")
    default = [r for r in tables[0]["Routes"] if r.get("DestinationCidrBlock") == "0.0.0.0/0"]
    assert len(default) == 1, f"workload table default routes {default!r}"
    got_tgw = default[0].get("TransitGatewayId")
    assert got_tgw == tgw, f"the workload default route targets {default[0]!r}, not {tgw}"

    # Hop 3: the workload attachment by gateway + VPC, and the TGW table it is associated with.
    by_vpc = _poll(lambda: ec2.describe_transit_gateway_attachments(Filters=[
        {"Name": "transit-gateway-id", "Values": [got_tgw]},
        {"Name": "resource-id", "Values": [vpc_id]}])["TransitGatewayAttachments"],
        lambda a: len(a) == 1 and (a[0].get("Association") or {}).get("State") == "associated",
        description=f"workload attachment associated")
    assert by_vpc[0]["TransitGatewayAttachmentId"] == wl_att, f"resource-id filter: {by_vpc!r}"
    got_trt = by_vpc[0]["Association"]["TransitGatewayRouteTableId"]
    assert got_trt == trt, f"the workload attachment is associated with {got_trt!r}, not {trt}"

    # Hop 4: the TGW table's exact default route -> its attachment -> the VPC behind it.
    want = {("0.0.0.0/0", "active", dmz_att)}
    found = _poll(lambda: _search(ec2, got_trt, "route-search.exact-match", ["0.0.0.0/0"]),
                  lambda s: s == want, description=f"{got_trt} default route active to {dmz_att}")
    assert found == want, f"exact-match default in {got_trt}: {sorted(found)!r}"
    (_cidr, _state, got_dmz_att), = found
    dmz = ec2.describe_transit_gateway_attachments(TransitGatewayAttachmentIds=[got_dmz_att])[
        "TransitGatewayAttachments"][0]
    assert (dmz["ResourceType"], dmz["ResourceId"]) == ("vpc", dmz_vpc), (
        f"the default route's attachment {got_dmz_att} fronts {dmz['ResourceType']}/"
        f"{dmz['ResourceId']}, expected vpc/{dmz_vpc}")
    cidr = ec2.describe_vpcs(VpcIds=[dmz["ResourceId"]])["Vpcs"][0]["CidrBlock"]
    assert cidr == "10.2.0.0/16", f"the derived DMZ VPC has CIDR {cidr!r}"


def _al2023_image(ec2) -> str:
    """The newest Amazon-owned AL2023 x86_64 image in this region (no SSM, so ec2 is the only service)."""
    images = ec2.describe_images(Owners=["amazon"], Filters=[
        {"Name": "name", "Values": ["al2023-ami-2023.*-kernel-*-x86_64"]},
        {"Name": "state", "Values": ["available"]}])["Images"]
    assert images, "no Amazon-owned AL2023 x86_64 image is visible in this region"
    return max(images, key=lambda i: i["CreationDate"])["ImageId"]


def _instance(ec2, iid: str):
    from botocore.exceptions import ClientError

    try:
        res = ec2.describe_instances(InstanceIds=[iid])["Reservations"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "InvalidInstanceID.NotFound":
            return None
        raise
    return res[0]["Instances"][0] if res else None


def _terminate(ec2, iid: str) -> None:
    """Terminate and wait for `terminated`, so the subnet and VPC deletes behind it can proceed."""
    _retry_delete(lambda: ec2.terminate_instances(InstanceIds=[iid]), f"instance {iid}")
    try:
        _poll(lambda: (_instance(ec2, iid) or {}).get("State", {}).get("Name", "terminated"),
              lambda s: s == "terminated", interval_s=5.0, description=f"instance {iid} terminated")
    except AssertionError as exc:
        raise RuntimeError(f"{exc}") from exc


#: Transit gateway, attachment, route-table and instance state machines settle in seconds to a few
#: minutes on real AWS; the tail is unbounded, so every wait is a poll against this deadline.
_EC2_DEADLINE_S = 600


def _poll(probe, predicate, *, timeout_s=_EC2_DEADLINE_S, interval_s=3.0, description="condition"):
    """Poll probe() until predicate(result) is truthy; return the final result (raises on timeout)."""
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if predicate(last):
            return last
        time.sleep(interval_s)
    raise AssertionError(f"{description} not met within {timeout_s}s. Last result: {last!r}")


def _error_code(fn) -> str:
    """The AWS error code fn() raises; raises itself when the call SUCCEEDS (real AWS rejects it)."""
    from botocore.exceptions import ClientError

    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"]
    raise AssertionError("the call succeeded; real AWS rejects it, so there is no error code")


_RETRYABLE = ("DependencyViolation", "IncorrectState", "InvalidState", "InUse", "Pending")


def _retry_delete(call, what: str, *, budget_s: float = 900.0) -> None:
    """One teardown call, retried while a dependency drains; a final failure raises."""
    deadline = time.monotonic() + budget_s
    last = None
    while time.monotonic() < deadline:
        try:
            call()
            return
        except Exception as exc:  # noqa: BLE001 - a teardown must not mask the verdict
            last = exc
            text = f"{type(exc).__name__} {exc}"
            if "NotFound" in text or "does not exist" in text:
                return
            if not any(t in text for t in _RETRYABLE):
                break
            time.sleep(5)
    raise RuntimeError(f"could not delete {what}: {last}")


def _azs(ec2, n: int) -> list[str]:
    zones = [z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]},
                 {"Name": "zone-type", "Values": ["availability-zone"]}])["AvailabilityZones"]]
    assert len(zones) >= n, f"region has {len(zones)} available zones {zones!r}; need {n}"
    return sorted(zones)[:n]


def _name(tag: str, rtype: str) -> list[dict]:
    return [{"ResourceType": rtype, "Tags": [{"Key": "Name", "Value": tag}]}]


def _vpc(ctx, ec2, cidr: str, tag: str) -> str:
    vpc = ec2.create_vpc(CidrBlock=cidr, TagSpecifications=_name(tag, "vpc"))["Vpc"]["VpcId"]
    ctx.on_cleanup(lambda: _retry_delete(lambda: ec2.delete_vpc(VpcId=vpc), f"vpc {vpc}"))
    return vpc


def _subnet(ctx, ec2, vpc: str, cidr: str, az: str, tag: str) -> str:
    sid = ec2.create_subnet(VpcId=vpc, CidrBlock=cidr, AvailabilityZone=az,
                            TagSpecifications=_name(tag, "subnet"))["Subnet"]["SubnetId"]
    ctx.on_cleanup(lambda: _retry_delete(lambda: ec2.delete_subnet(SubnetId=sid), f"subnet {sid}"))
    return sid


def _route_table(ctx, ec2, vpc: str, subnet: str | None, tag: str) -> str:
    """A custom route table, explicitly associated with `subnet` when one is given."""
    rt = ec2.create_route_table(VpcId=vpc, TagSpecifications=_name(tag, "route-table"))[
        "RouteTable"]["RouteTableId"]
    ctx.on_cleanup(lambda: _retry_delete(lambda: ec2.delete_route_table(RouteTableId=rt),
                                         f"route table {rt}"))
    if subnet:
        assoc = ec2.associate_route_table(RouteTableId=rt, SubnetId=subnet)["AssociationId"]
        ctx.on_cleanup(lambda: _retry_delete(
            lambda: ec2.disassociate_route_table(AssociationId=assoc), f"association {assoc}"))
    return rt


def _igw(ctx, ec2, tag: str) -> str:
    igw = ec2.create_internet_gateway(TagSpecifications=_name(tag, "internet-gateway"))[
        "InternetGateway"]["InternetGatewayId"]
    ctx.on_cleanup(lambda: _retry_delete(lambda: ec2.delete_internet_gateway(InternetGatewayId=igw),
                                         f"internet gateway {igw}"))
    return igw


def _attach_igw(ctx, ec2, igw: str, vpc: str) -> None:
    ec2.attach_internet_gateway(InternetGatewayId=igw, VpcId=vpc)
    ctx.on_cleanup(lambda: _retry_delete(
        lambda: ec2.detach_internet_gateway(InternetGatewayId=igw, VpcId=vpc),
        f"igw attachment {igw}/{vpc}"))


def _routes(ec2, rt: str) -> list[tuple]:
    """(destination, target) per route, order-free; the target is whichever *Id key is set."""
    out = []
    for r in ec2.describe_route_tables(RouteTableIds=[rt])["RouteTables"][0]["Routes"]:
        target = next((r[k] for k in ("GatewayId", "TransitGatewayId", "NatGatewayId",
                                      "NetworkInterfaceId", "VpcPeeringConnectionId") if r.get(k)),
                      None)
        out.append((r.get("DestinationCidrBlock"), target))
    return sorted(out)


#: The gateway options: both default route tables disabled.
_TGW_OPTIONS = {
    "AmazonSideAsn": 64512,
    "DefaultRouteTableAssociation": "disable",
    "DefaultRouteTablePropagation": "disable",
    "VpnEcmpSupport": "enable",
    "DnsSupport": "enable",
}


def _tgw(ctx, ec2, tag: str) -> str:
    """A transit gateway with those options, polled to `available`."""
    tgw = ec2.create_transit_gateway(Description="sim2real nfwr", Options=dict(_TGW_OPTIONS),
                                     TagSpecifications=_name(tag, "transit-gateway"))[
        "TransitGateway"]["TransitGatewayId"]
    ctx.on_cleanup(lambda: _retry_delete(lambda: ec2.delete_transit_gateway(TransitGatewayId=tgw),
                                         f"transit gateway {tgw}"))
    _poll(lambda: ec2.describe_transit_gateways(TransitGatewayIds=[tgw])["TransitGateways"][0]["State"],
          lambda s: s == "available", description=f"transit gateway {tgw} available")
    return tgw


def _tgw_rt(ctx, ec2, tgw: str, tag: str) -> str:
    rt = ec2.create_transit_gateway_route_table(
        TransitGatewayId=tgw, TagSpecifications=_name(tag, "transit-gateway-route-table"))[
        "TransitGatewayRouteTable"]["TransitGatewayRouteTableId"]
    ctx.on_cleanup(lambda: _retry_delete(
        lambda: ec2.delete_transit_gateway_route_table(TransitGatewayRouteTableId=rt),
        f"tgw route table {rt}"))
    _poll(lambda: ec2.describe_transit_gateway_route_tables(TransitGatewayRouteTableIds=[rt])[
        "TransitGatewayRouteTables"][0]["State"], lambda s: s == "available",
        description=f"tgw route table {rt} available")
    return rt


def _attach(ctx, ec2, tgw: str, vpc: str, subnets: list[str], tag: str) -> str:
    """A VPC attachment polled to `available`; its cleanup waits for `deleted` so the subnets free."""
    att = ec2.create_transit_gateway_vpc_attachment(
        TransitGatewayId=tgw, VpcId=vpc, SubnetIds=subnets,
        TagSpecifications=_name(tag, "transit-gateway-attachment"))[
        "TransitGatewayVpcAttachment"]["TransitGatewayAttachmentId"]

    def _drop() -> None:
        _retry_delete(lambda: ec2.delete_transit_gateway_vpc_attachment(
            TransitGatewayAttachmentId=att), f"tgw attachment {att}")
        try:
            _poll(lambda: _attachment_state(ec2, att), lambda s: s in ("deleted", "gone"),
                  interval_s=5.0, description=f"attachment {att} deleted")
        except AssertionError as exc:
            raise RuntimeError(f"{exc}") from exc

    ctx.on_cleanup(_drop)
    _poll(lambda: _attachment_state(ec2, att), lambda s: s == "available",
          description=f"attachment {att} available")
    return att


def _attachment_state(ec2, att: str) -> str:
    got = ec2.describe_transit_gateway_attachments(TransitGatewayAttachmentIds=[att])[
        "TransitGatewayAttachments"]
    return got[0]["State"] if got else "gone"


def _search(ec2, rt: str, name: str, values: list[str]) -> set[tuple]:
    """(cidr, state, attachment-or-None) per route the filter returns, order-free."""
    routes = ec2.search_transit_gateway_routes(
        TransitGatewayRouteTableId=rt, Filters=[{"Name": name, "Values": values}])["Routes"]
    out = set()
    for r in routes:
        atts = [a["TransitGatewayAttachmentId"] for a in r.get("TransitGatewayAttachments") or []]
        out.add((r["DestinationCidrBlock"], r["State"], atts[0] if atts else None))
    return out


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
