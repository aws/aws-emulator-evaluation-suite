"""transit-gateway-network-function-attachment-created-by-zone-id-reads-back-zone-and-service."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "transit-gateway-network-function-attachment-created-by-zone-id-reads-back-zone-and-service"
GROUP = "transit-gateway-attachments"
SERVICES = ["ec2"]


def _budget(ctx, cap):
    left = ctx.time_left()
    left = 1700.0 if left is None else left
    return max(30.0, min(cap, left - 420.0))


def _wait(read, done, budget_s, what):
    deadline = time.monotonic() + budget_s
    seen = None
    while True:
        seen = read()
        if done(seen):
            return seen
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached within {budget_s:.0f}s; last read {seen!r}")
        time.sleep(2)


def _ignore(call, *codes):
    try:
        call()
    except ClientError as exc:
        if exc.response["Error"]["Code"] not in codes:
            raise


def _hub_state(ec2, tgw_id):
    try:
        rows = ec2.describe_transit_gateways(TransitGatewayIds=[tgw_id])["TransitGateways"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "InvalidTransitGatewayID.NotFound":
            return "deleted"
        raise
    return rows[0]["State"] if rows else "deleted"


def _attachment(ec2, attachment_id):
    try:
        rows = ec2.describe_transit_gateway_network_function_attachments(
            TransitGatewayAttachmentIds=[attachment_id])["TransitGatewayNetworkFunctionAttachments"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "InvalidTransitGatewayAttachmentID.NotFound":
            return {"State": "deleted"}
        raise
    return rows[0] if rows else {"State": "deleted"}


def _live_connections(ec2, service_id):
    rows = ec2.describe_vpc_endpoint_connections(
        Filters=[{"Name": "service-id", "Values": [service_id]}])["VpcEndpointConnections"]
    return [r["VpcEndpointState"] for r in rows
            if r["VpcEndpointState"] not in ("deleted", "rejected", "failed", "expired")]


_MOVING = ("pending", "initiating", "initiatingRequest", "modifying", "deleting", "rollingBack")


def _settled(ec2, attachment_id):
    """The attachment's state once it is no longer moving between states."""
    return _wait(lambda: _attachment(ec2, attachment_id)["State"], lambda s: s not in _MOVING,
                 900.0, "attachment state settled")


def _drop_attachment(ec2, attachment_id):
    if _settled(ec2, attachment_id) == "deleted":
        return
    _ignore(lambda: ec2.delete_transit_gateway_network_function_attachment(
        TransitGatewayAttachmentId=attachment_id), "InvalidTransitGatewayAttachmentID.NotFound")
    _wait(lambda: _attachment(ec2, attachment_id)["State"], lambda s: s == "deleted", 900.0, "attachment deleted")


def _drop_hub(ec2, tgw_id):
    _ignore(lambda: ec2.delete_transit_gateway(TransitGatewayId=tgw_id), "InvalidTransitGatewayID.NotFound")
    _wait(lambda: _hub_state(ec2, tgw_id), lambda s: s == "deleted", 900.0, "transit gateway deleted")


def _drop_service(ec2, service_id, holder):
    # The service is deleted only once the attachment that uses it is gone.
    if "attachment" in holder:
        state = _settled(ec2, holder["attachment"])
        assert state == "deleted", f"the attachment is still {state!r}; the endpoint service is kept"
    _wait(lambda: _live_connections(ec2, service_id), lambda c: c == [], 600.0, "endpoint connections closed")
    _ignore(lambda: ec2.delete_vpc_endpoint_service_configurations(ServiceIds=[service_id]),
            "InvalidVpcEndpointServiceId.NotFound")


def _drop_balancer(ctx, elb, arn):
    _ignore(lambda: elb.delete_load_balancer(LoadBalancerArn=arn), "LoadBalancerNotFound")
    # The wait fits the teardown's own remaining time.
    left = ctx.time_left()
    attempts = max(1, int(min(300.0, 300.0 if left is None else left) / 2))
    elb.get_waiter("load_balancers_deleted").wait(
        LoadBalancerArns=[arn], WaiterConfig={"Delay": 2, "MaxAttempts": attempts})


def _drop_subnet(ec2, subnet_id):
    # The balancer's interfaces can outlive its delete for a while; wait for them, then delete once.
    _wait(lambda: ec2.describe_network_interfaces(
        Filters=[{"Name": "subnet-id", "Values": [subnet_id]}])["NetworkInterfaces"],
        lambda nis: nis == [], 600.0, "subnet interfaces released")
    _ignore(lambda: ec2.delete_subnet(SubnetId=subnet_id), "InvalidSubnetID.NotFound")


@tags("axis:happy-path", "cap:c4", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A network function attachment created with only AvailabilityZoneIds reads back that zone ID,
    its zone name, the transit gateway and the endpoint service, and opens a connection on that service.
    """
    ec2 = ctx.client("ec2")
    elb = ctx.client("elbv2")
    name = ctx.unique_name("sim2real-behav-nfa-")
    tags_ = [{"Key": "Name", "Value": name}, {"Key": "sim2real", "Value": name}]

    zones = {z["ZoneId"]: z["ZoneName"] for z in ec2.describe_availability_zones(Filters=[
        {"Name": "state", "Values": ["available"]},
        {"Name": "zone-type", "Values": ["availability-zone"]}])["AvailabilityZones"]}
    assert zones, "the Region reports no available Availability Zone"
    zone_id = sorted(zones)[0]
    assert re.fullmatch(r"[a-z]{3,4}\d-az\d+", zone_id), f"zone id {zone_id!r} is off its pattern"

    vpc_id = ec2.create_vpc(CidrBlock="10.71.0.0/24", TagSpecifications=[
        {"ResourceType": "vpc", "Tags": tags_}])["Vpc"]["VpcId"]
    ctx.on_cleanup(lambda v=vpc_id: _ignore(lambda: ec2.delete_vpc(VpcId=v), "InvalidVpcID.NotFound"))
    subnet_id = ec2.create_subnet(VpcId=vpc_id, CidrBlock="10.71.0.0/26", AvailabilityZoneId=zone_id,
                                  TagSpecifications=[{"ResourceType": "subnet", "Tags": tags_}])["Subnet"]["SubnetId"]
    ctx.on_cleanup(lambda s=subnet_id: _drop_subnet(ec2, s))

    lb_name = name[-32:].strip("-")
    lb_arn = elb.create_load_balancer(Name=lb_name, Type="gateway", Subnets=[subnet_id],
                                      Tags=tags_)["LoadBalancers"][0]["LoadBalancerArn"]
    ctx.on_cleanup(lambda a=lb_arn: _drop_balancer(ctx, elb, a))
    assert re.fullmatch(
        rf"arn:aws[a-z-]*:elasticloadbalancing:{re.escape(ctx.region)}:{ctx.account}:loadbalancer/gwy/"
        rf"{re.escape(lb_name)}/[0-9a-f]{{16}}", lb_arn), f"load balancer ARN {lb_arn!r} is off its pattern"
    elb.get_waiter("load_balancer_available").wait(
        LoadBalancerArns=[lb_arn], WaiterConfig={"Delay": 2, "MaxAttempts": 300})

    service = ec2.create_vpc_endpoint_service_configuration(
        GatewayLoadBalancerArns=[lb_arn], AcceptanceRequired=False,
        TagSpecifications=[{"ResourceType": "vpc-endpoint-service", "Tags": tags_}])["ServiceConfiguration"]
    service_id, service_name = service["ServiceId"], service["ServiceName"]
    holder = {}
    ctx.on_cleanup(lambda s=service_id: _drop_service(ec2, s, holder))
    assert re.fullmatch(r"vpce-svc-[0-9a-f]{17}", service_id), f"service id {service_id!r} is off its pattern"
    assert service_name.endswith(service_id), f"service name {service_name!r} does not end in its id"

    tgw_id = ec2.create_transit_gateway(Description=name, TagSpecifications=[
        {"ResourceType": "transit-gateway", "Tags": tags_}])["TransitGateway"]["TransitGatewayId"]
    ctx.on_cleanup(lambda t=tgw_id: _drop_hub(ec2, t))
    assert re.fullmatch(r"tgw-[0-9a-f]{17}", tgw_id), f"transit gateway id {tgw_id!r} is off its pattern"
    _wait(lambda: _hub_state(ec2, tgw_id), lambda s: s != "pending", _budget(ctx, 900.0), "transit gateway ready")
    assert _hub_state(ec2, tgw_id) == "available", "the transit gateway did not become available"

    created = ec2.create_transit_gateway_network_function_attachment(
        TransitGatewayId=tgw_id, ServiceName=service_name, AvailabilityZoneIds=[zone_id],
        TagSpecifications=[{"ResourceType": "transit-gateway-attachment", "Tags": tags_}],
    )["TransitGatewayNetworkFunctionAttachment"]
    attachment_id = created["TransitGatewayAttachmentId"]
    holder["attachment"] = attachment_id
    ctx.on_cleanup(lambda a=attachment_id: _drop_attachment(ec2, a))
    assert re.fullmatch(r"tgw-attach-[0-9a-f]{17}", attachment_id), (
        f"attachment id {attachment_id!r} is off its pattern")

    def _read_live():
        row = _attachment(ec2, attachment_id)
        if row["State"] in ("failed", "rejected", "deleted"):
            raise AssertionError(f"the attachment ended in {row['State']!r} instead of 'available'")
        return row

    final = _wait(_read_live, lambda a: a["State"] == "available", _budget(ctx, 1200.0), "attachment available")
    view = {k: final.get(k) for k in ("TransitGatewayId", "ResourceId", "AvailabilityZoneIds",
                                      "AvailabilityZones", "TransitGatewayOwnerId", "State")}
    want = {"TransitGatewayId": tgw_id, "ResourceId": service_name, "AvailabilityZoneIds": [zone_id],
            "AvailabilityZones": [zones[zone_id]], "TransitGatewayOwnerId": ctx.account, "State": "available"}
    assert view == want, f"the attachment reads back {view!r}, expected {want!r}"

    by_hub = ec2.describe_transit_gateway_network_function_attachments(
        Filters=[{"Name": "transit-gateway-id", "Values": [tgw_id]}])["TransitGatewayNetworkFunctionAttachments"]
    assert [a["TransitGatewayAttachmentId"] for a in by_hub] == [attachment_id], (
        f"the transit gateway filter lists {len(by_hub)} attachment(s), expected only this one")

    connections = _wait(lambda: _live_connections(ec2, service_id), lambda c: c == ["available"],
                        _budget(ctx, 300.0), "one available endpoint connection")
    assert connections == ["available"], f"endpoint connections on the service: {connections!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
