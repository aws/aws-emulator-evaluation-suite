"""route-analysis-follows-propagated-transit-gateway-routes."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "route-analysis-follows-propagated-transit-gateway-routes"
GROUP = "route-analysis"
SERVICES = ["networkmanager"]

_MARK = [{"Key": "sim2real", "Value": CHECK}]
_NM_GONE = ("ResourceNotFoundException",)
# Each provisioning wait is bounded by this and by what is left of the check's own budget.
_PROVISION_BUDGET_S = 900.0
_CLEANUP_WAIT_S = 420.0
_SOURCE_CIDR = "10.21.0.0/16"
_TARGET_CIDR = "10.22.0.0/16"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _budget(ctx, cap: float) -> float:
    left = ctx.time_left()
    return cap if left is None else max(60.0, min(cap, left - 480.0))


def _wait(read, done, what: str, budget_s: float):
    """Poll ``read()`` until ``done(value)``, backing off from 2 s; raise naming the last value."""
    deadline = time.monotonic() + budget_s
    delay = 2.0
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} did not settle in {budget_s:.0f} s; last read {value!r}")
        time.sleep(delay)
        delay = min(delay * 2, 20.0)


def _ec2_state(read, gone_code: str):
    """The resource's State, or ``deleted`` once EC2 no longer finds it."""
    try:
        items = read()
    except ClientError as exc:
        if exc.response["Error"]["Code"] == gone_code:
            return "deleted"
        raise
    return items[0]["State"] if items else "deleted"


def _tag_spec(kind: str, name: str) -> list[dict]:
    return [{"ResourceType": kind, "Tags": [{"Key": "Name", "Value": name}, *_MARK]}]


def _network(ctx, ec2, cidr: str, held: dict) -> tuple[str, str]:
    """A VPC with one subnet; its delete refuses to run while an attachment in it is not gone."""
    name = ctx.unique_name("sim2real-behav-nm-vpc-")
    vpc_id = ec2.create_vpc(CidrBlock=cidr, TagSpecifications=_tag_spec("vpc", name))["Vpc"][
        "VpcId"
    ]

    def drop_vpc(v=vpc_id) -> None:
        if held.get(v):
            raise AssertionError(f"VPC {v} kept: {held[v]}")
        _teardown(lambda: ec2.delete_vpc(VpcId=v), "InvalidVpcID.NotFound")()

    ctx.on_cleanup(drop_vpc)
    zones = sorted(
        z["ZoneName"]
        for z in ec2.describe_availability_zones(
            Filters=[{"Name": "state", "Values": ["available"]}]
        )["AvailabilityZones"]
        if z.get("ZoneType", "availability-zone") == "availability-zone"
    )
    assert zones, "the Region reports no available Availability Zone"
    subnet_cidr = cidr.replace(".0.0/16", ".1.0/24")
    subnet_id = ec2.create_subnet(
        VpcId=vpc_id, CidrBlock=subnet_cidr, AvailabilityZone=zones[0],
        TagSpecifications=_tag_spec("subnet", name),
    )["Subnet"]["SubnetId"]

    def drop_subnet(s=subnet_id, v=vpc_id) -> None:
        if held.get(v):
            raise AssertionError(f"subnet {s} kept: {held[v]}")
        _teardown(lambda: ec2.delete_subnet(SubnetId=s), "InvalidSubnetID.NotFound")()

    ctx.on_cleanup(drop_subnet)
    return vpc_id, subnet_id


def _attach(ctx, ec2, tgw_id: str, vpc_id: str, subnet_id: str, held: dict) -> str:
    att_id = ec2.create_transit_gateway_vpc_attachment(
        TransitGatewayId=tgw_id, VpcId=vpc_id, SubnetIds=[subnet_id],
        TagSpecifications=_tag_spec(
            "transit-gateway-attachment", ctx.unique_name("sim2real-behav-nm-att-")
        ),
    )["TransitGatewayVpcAttachment"]["TransitGatewayAttachmentId"]
    held[vpc_id] = f"attachment {att_id} not confirmed deleted"
    gone = "InvalidTransitGatewayAttachmentID.NotFound"

    def read(a=att_id):
        return ec2.describe_transit_gateway_vpc_attachments(TransitGatewayAttachmentIds=[a])[
            "TransitGatewayVpcAttachments"
        ]

    def drop(a=att_id, v=vpc_id) -> None:
        state = _wait(lambda: _ec2_state(read, gone), lambda s: s not in ("pending", "initiating"),
                      f"attachment {a} before delete", _CLEANUP_WAIT_S)
        if state != "deleted":
            _teardown(lambda: ec2.delete_transit_gateway_vpc_attachment(
                TransitGatewayAttachmentId=a), gone)()
        _wait(lambda: _ec2_state(read, gone), lambda s: s == "deleted",
              f"attachment {a} delete", _CLEANUP_WAIT_S)
        held.pop(v, None)

    ctx.on_cleanup(drop)
    return att_id


def _route_active(ec2, table_id: str, cidr: str) -> bool:
    routes = ec2.search_transit_gateway_routes(
        TransitGatewayRouteTableId=table_id,
        Filters=[{"Name": "route-search.exact-match", "Values": [cidr]}],
    )["Routes"]
    return any(r["State"] == "active" for r in routes)


def _analysis(nm, gn_id: str, analysis_id: str) -> dict:
    return nm.get_route_analysis(GlobalNetworkId=gn_id, RouteAnalysisId=analysis_id)[
        "RouteAnalysis"
    ]


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A route analysis between two VPC attachments of a registered transit gateway completes
    CONNECTED through the default route table to the destination attachment, matching the
    destination VPC's propagated CIDR.

    Reference: https://docs.aws.amazon.com/networkmanager/latest/APIReference/API_StartRouteAnalysis.html
    Reference: https://docs.aws.amazon.com/network-manager/latest/cloudwan/cloudwan-tgw-networks.html
    """
    ec2 = ctx.client("ec2")
    nm = ctx.client("networkmanager")
    held: dict = {}

    src_vpc, src_subnet = _network(ctx, ec2, _SOURCE_CIDR, held)
    dst_vpc, dst_subnet = _network(ctx, ec2, _TARGET_CIDR, held)

    tgw = ec2.create_transit_gateway(
        Description="sim2real route analysis gateway",
        TagSpecifications=_tag_spec("transit-gateway", ctx.unique_name("sim2real-behav-nm-tgw-")),
    )["TransitGateway"]
    tgw_id, tgw_arn = tgw["TransitGatewayId"], tgw["TransitGatewayArn"]
    tgw_gone = "InvalidTransitGatewayID.NotFound"

    def read_tgw(t=tgw_id):
        return ec2.describe_transit_gateways(TransitGatewayIds=[t])["TransitGateways"]

    def drop_tgw(t=tgw_id) -> None:
        state = _wait(lambda: _ec2_state(read_tgw, tgw_gone), lambda s: s != "pending",
                      f"transit gateway {t} before delete", _CLEANUP_WAIT_S)
        if state != "deleted":
            _teardown(lambda: ec2.delete_transit_gateway(TransitGatewayId=t), tgw_gone)()
        _wait(lambda: _ec2_state(read_tgw, tgw_gone), lambda s: s == "deleted",
              f"transit gateway {t} delete", _CLEANUP_WAIT_S)

    ctx.on_cleanup(drop_tgw)

    gn = nm.create_global_network(Description="sim2real route analysis", Tags=_MARK)[
        "GlobalNetwork"
    ]
    gn_id = gn["GlobalNetworkId"]
    ctx.on_cleanup(
        _teardown(lambda g=gn_id: nm.delete_global_network(GlobalNetworkId=g), *_NM_GONE)
    )

    _wait(lambda: _ec2_state(read_tgw, tgw_gone), lambda s: s == "available",
          "transit gateway", _budget(ctx, _PROVISION_BUDGET_S))
    owner = read_tgw()[0]["OwnerId"]

    reg = nm.register_transit_gateway(GlobalNetworkId=gn_id, TransitGatewayArn=tgw_arn)[
        "TransitGatewayRegistration"
    ]
    assert reg["TransitGatewayArn"] == tgw_arn, f"registration names {reg!r}"

    def read_reg() -> list[dict]:
        return nm.get_transit_gateway_registrations(
            GlobalNetworkId=gn_id, TransitGatewayArns=[tgw_arn]
        )["TransitGatewayRegistrations"]

    def deregister(g=gn_id, arn=tgw_arn) -> None:
        _teardown(lambda: nm.deregister_transit_gateway(GlobalNetworkId=g, TransitGatewayArn=arn),
                  *_NM_GONE)()
        _wait(read_reg, lambda regs: not regs, "transit gateway deregistration", _CLEANUP_WAIT_S)

    ctx.on_cleanup(deregister)

    src_att = _attach(ctx, ec2, tgw_id, src_vpc, src_subnet, held)
    dst_att = _attach(ctx, ec2, tgw_id, dst_vpc, dst_subnet, held)
    for att in (src_att, dst_att):
        _wait(
            lambda a=att: _ec2_state(
                lambda: ec2.describe_transit_gateway_vpc_attachments(
                    TransitGatewayAttachmentIds=[a])["TransitGatewayVpcAttachments"],
                "InvalidTransitGatewayAttachmentID.NotFound"),
            lambda s: s == "available", f"attachment {att}", _budget(ctx, _PROVISION_BUDGET_S))

    _wait(read_reg, lambda regs: bool(regs) and regs[0]["State"]["Code"] == "AVAILABLE",
          "transit gateway registration", _budget(ctx, _PROVISION_BUDGET_S))

    table_id = read_tgw()[0]["Options"]["AssociationDefaultRouteTableId"]
    _wait(lambda: _route_active(ec2, table_id, _TARGET_CIDR), bool,
          f"propagated route {_TARGET_CIDR}", _budget(ctx, _PROVISION_BUDGET_S))

    arn_prefix = tgw_arn.rsplit(":", 1)[0]
    src_arn = f"{arn_prefix}:transit-gateway-attachment/{src_att}"
    dst_arn = f"{arn_prefix}:transit-gateway-attachment/{dst_att}"
    src_ip, dst_ip = "10.21.1.10", "10.22.1.10"

    # The global network discovers a registered gateway's attachments after registration settles.
    def known_attachments() -> set:
        arns, token = set(), None
        while True:
            kw = {"NextToken": token} if token else {}
            page = nm.get_network_resources(
                GlobalNetworkId=gn_id, RegisteredGatewayArn=tgw_arn,
                ResourceType="transit-gateway-attachment", **kw,
            )
            arns.update(r.get("ResourceArn") for r in page["NetworkResources"])
            token = page.get("NextToken")
            if not token:
                return arns

    _wait(known_attachments, lambda arns: {src_arn, dst_arn} <= arns,
          "attachments in the global network", _budget(ctx, _PROVISION_BUDGET_S))

    started = nm.start_route_analysis(
        GlobalNetworkId=gn_id,
        Source={"TransitGatewayAttachmentArn": src_arn, "IpAddress": src_ip},
        Destination={"TransitGatewayAttachmentArn": dst_arn, "IpAddress": dst_ip},
    )["RouteAnalysis"]
    analysis_id = started["RouteAnalysisId"]
    assert analysis_id, f"StartRouteAnalysis returned no RouteAnalysisId: {started!r}"
    echoed = (started["GlobalNetworkId"], started["OwnerAccountId"], started["Status"],
              started["Source"], started["Destination"], started["IncludeReturnPath"],
              started["UseMiddleboxes"])
    want_source = {"TransitGatewayAttachmentArn": src_arn, "TransitGatewayArn": tgw_arn,
                   "IpAddress": src_ip}
    want_dest = {"TransitGatewayAttachmentArn": dst_arn, "TransitGatewayArn": tgw_arn,
                 "IpAddress": dst_ip}
    assert echoed[:2] == (gn_id, owner) and echoed[2] in ("RUNNING", "SUCCEEDED"), (
        f"StartRouteAnalysis answered {started!r}"
    )
    assert echoed[3:] == (want_source, want_dest, False, False), (
        f"StartRouteAnalysis endpoints/flags {echoed[3:]!r}"
    )

    done = _wait(lambda: _analysis(nm, gn_id, analysis_id), lambda a: a["Status"] != "RUNNING",
                 "route analysis", _budget(ctx, 300.0))
    # AWS reports a finished analysis as SUCCEEDED, a value outside the modelled status enum.
    assert done["Status"] == "SUCCEEDED", f"route analysis ended {done!r}"
    forward = done["ForwardPath"]
    assert forward["CompletionStatus"] == {"ResultCode": "CONNECTED"}, (
        f"forward path between the attachments: {forward!r}"
    )
    table_arn = f"{arn_prefix}:transit-gateway-route-table/{table_id}"
    hops = [(c["Sequence"], c["Resource"]["ResourceType"], c["Resource"]["ResourceArn"],
             c["Resource"]["RegisteredGatewayArn"], c.get("DestinationCidrBlock"))
            for c in forward["Path"]]
    assert hops == [
        (0, "transit-gateway-attachment", src_arn, tgw_arn, None),
        (1, "transit-gateway-route-table", table_arn, tgw_arn, None),
        (2, "transit-gateway-attachment", dst_arn, tgw_arn, _TARGET_CIDR),
    ], f"the analysed path was {hops!r}"
    assert "ReturnPath" not in done, f"a return path was analysed without being asked: {done!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
