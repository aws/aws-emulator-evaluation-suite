"""accept-endpoint-connections-by-transit-gateway-attachment-on-nlb-service-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'accept-endpoint-connections-by-transit-gateway-attachment-on-nlb-service-rejected'
GROUP = 'privatelink'
SERVICES = ['ec2']

def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _shaped(value, pattern: str, what: str) -> str:
    """``value`` when it is a string fully matching ``pattern``; otherwise fail naming ``what``."""
    assert isinstance(value, str) and re.fullmatch(pattern, value), (
        f"{what} is not shaped like {pattern}: {type(value).__name__} of length "
        f"{len(value) if isinstance(value, str) else 'n/a'}"
    )
    return value


def _error(fn) -> tuple[str, str]:
    """(code, message) of the refusal ``fn`` raises; a success raises naming what came back."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _until(ctx, read, done, what: str, cap_s: float = 600.0):
    left = ctx.time_left()
    cap = cap_s if left is None else max(5.0, min(cap_s, left - 60.0))
    end = time.monotonic() + cap
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > end:
            raise AssertionError(f"timed out waiting for {what}; last read {value!r}")
        time.sleep(2)


def _tags(kind: str, value: str) -> list:
    return [{"ResourceType": kind, "Tags": [{"Key": "sim2real", "Value": value},
                                            {"Key": "Name", "Value": value}]}]


def _lb_state(elb, arn: str) -> str:
    try:
        lbs = elb.describe_load_balancers(LoadBalancerArns=[arn])["LoadBalancers"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "LoadBalancerNotFound":
            return "gone"
        raise
    return lbs[0]["State"]["Code"] if lbs else "gone"


def _endpoint_state(ec2, endpoint_id: str) -> str:
    try:
        rows = ec2.describe_vpc_endpoints(VpcEndpointIds=[endpoint_id])["VpcEndpoints"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "InvalidVpcEndpointId.NotFound":
            return "gone"
        raise
    return rows[0]["State"] if rows else "gone"


def _connection_state(ec2, service_id: str, endpoint_id: str) -> str | None:
    pages = ec2.get_paginator("describe_vpc_endpoint_connections").paginate(
        Filters=[{"Name": "service-id", "Values": [service_id]}]
    )
    for page in pages:
        for conn in page["VpcEndpointConnections"]:
            if conn["VpcEndpointId"] == endpoint_id:
                return conn["VpcEndpointState"]
    return None


def _tgw_state(ec2, tgw_id: str) -> str:
    rows = ec2.describe_transit_gateways(TransitGatewayIds=[tgw_id])["TransitGateways"]
    return rows[0]["State"] if rows else "deleted"


def _attachment_state(ec2, attachment_id: str) -> str:
    rows = ec2.describe_transit_gateway_vpc_attachments(
        TransitGatewayAttachmentIds=[attachment_id])["TransitGatewayVpcAttachments"]
    return rows[0]["State"] if rows else "deleted"


def _delete_tgw(ctx, ec2, tgw_id: str) -> None:
    ec2.delete_transit_gateway(TransitGatewayId=tgw_id)
    _until(ctx, lambda: _tgw_state(ec2, tgw_id), lambda s: s == "deleted",
           "the transit gateway to be deleted", 400.0)


def _delete_attachment(ctx, ec2, attachment_id: str) -> None:
    ec2.delete_transit_gateway_vpc_attachment(TransitGatewayAttachmentId=attachment_id)
    _until(ctx, lambda: _attachment_state(ec2, attachment_id), lambda s: s == "deleted",
           "the transit gateway attachment to be deleted", 400.0)


def _delete_subnet(ctx, ec2, subnet_id: str) -> None:
    # Load balancer and endpoint interfaces are released asynchronously after their owners go.
    _until(ctx, lambda: ec2.describe_network_interfaces(
        Filters=[{"Name": "subnet-id", "Values": [subnet_id]}])["NetworkInterfaces"],
        lambda enis: not enis, f"subnet {subnet_id} to hold no network interfaces", 300.0)
    ec2.delete_subnet(SubnetId=subnet_id)


def _delete_lb(ctx, elb, arn: str) -> None:
    elb.delete_load_balancer(LoadBalancerArn=arn)
    _until(ctx, lambda: _lb_state(elb, arn), lambda s: s == "gone", "the load balancer to go", 300.0)


def _service_state(ec2, service_id: str) -> str:
    try:
        rows = ec2.describe_vpc_endpoint_service_configurations(
            ServiceIds=[service_id])["ServiceConfigurations"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "InvalidVpcEndpointServiceId.NotFound":
            return "gone"
        raise
    return rows[0]["ServiceState"] if rows else "gone"


def _delete_service(ctx, ec2, service_id: str) -> None:
    bad = ec2.delete_vpc_endpoint_service_configurations(ServiceIds=[service_id])["Unsuccessful"]
    if bad:
        raise AssertionError(f"endpoint service delete failed: {bad!r}")
    _until(ctx, lambda: _service_state(ec2, service_id), lambda s: s in ("gone", "Deleted"),
           "the endpoint service to be deleted", 300.0)


def _delete_endpoint(ctx, ec2, endpoint_id: str) -> None:
    bad = ec2.delete_vpc_endpoints(VpcEndpointIds=[endpoint_id])["Unsuccessful"]
    if bad:
        raise AssertionError(f"endpoint delete failed: {bad!r}")
    _until(ctx, lambda: _endpoint_state(ec2, endpoint_id),
           lambda s: s in ("gone", "deleted"), "the endpoint to be deleted", 300.0)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """On a Network Load Balancer endpoint service, accepting by a live transit gateway attachment id is
    refused as an unknown attachment and leaves the pending connection pending; the endpoint id works.

    Reference: https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_AcceptVpcEndpointConnections.html
    """
    ec2 = ctx.client("ec2")
    elb = ctx.client("elbv2")
    tag_value = ctx.unique_name("sim2real-tgwacc-")

    zones = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]},
                 {"Name": "zone-type", "Values": ["availability-zone"]}])["AvailabilityZones"])
    assert zones, "no available availability zone in the region"

    vpc_id = ec2.create_vpc(CidrBlock="10.74.0.0/16",
                            TagSpecifications=_tags("vpc", tag_value))["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_vpc(VpcId=vpc_id), "InvalidVpcID.NotFound"))
    _shaped(vpc_id, r"vpc-[0-9a-f]{8,17}", "the VpcId CreateVpc returned")
    subnet_id = ec2.create_subnet(VpcId=vpc_id, CidrBlock="10.74.1.0/24", AvailabilityZone=zones[0],
                                  TagSpecifications=_tags("subnet", tag_value))["Subnet"]["SubnetId"]
    ctx.on_cleanup(_teardown(lambda: _delete_subnet(ctx, ec2, subnet_id),
                             "InvalidSubnetID.NotFound"))
    _shaped(subnet_id, r"subnet-[0-9a-f]{8,17}", "the SubnetId CreateSubnet returned")

    # The transit gateway provisions while the load balancer does.
    tgw_id = ec2.create_transit_gateway(
        Description=tag_value, TagSpecifications=_tags("transit-gateway", tag_value),
    )["TransitGateway"]["TransitGatewayId"]
    ctx.on_cleanup(_teardown(lambda: _delete_tgw(ctx, ec2, tgw_id),
                             "InvalidTransitGatewayID.NotFound"))
    _shaped(tgw_id, r"tgw-[0-9a-f]{8,17}", "the TransitGatewayId CreateTransitGateway returned")

    lb_name = tag_value[:32].rstrip("-")
    lb_arn = elb.create_load_balancer(
        Name=lb_name, Type="network", Scheme="internal", Subnets=[subnet_id],
        Tags=[{"Key": "sim2real", "Value": tag_value}],
    )["LoadBalancers"][0]["LoadBalancerArn"]
    ctx.on_cleanup(_teardown(lambda: _delete_lb(ctx, elb, lb_arn), "LoadBalancerNotFound"))
    _shaped(lb_arn, rf"arn:aws[a-z-]*:elasticloadbalancing:{re.escape(ctx.region)}:"
                    rf"{re.escape(ctx.account)}:loadbalancer/net/{re.escape(lb_name)}/[0-9a-f]{{16}}",
            "the LoadBalancerArn CreateLoadBalancer returned")
    _until(ctx, lambda: _lb_state(elb, lb_arn), lambda s: s == "active",
           "the load balancer to become active")

    _until(ctx, lambda: _tgw_state(ec2, tgw_id), lambda s: s == "available",
           "the transit gateway to become available")
    attachment_id = ec2.create_transit_gateway_vpc_attachment(
        TransitGatewayId=tgw_id, VpcId=vpc_id, SubnetIds=[subnet_id],
        TagSpecifications=_tags("transit-gateway-attachment", tag_value),
    )["TransitGatewayVpcAttachment"]["TransitGatewayAttachmentId"]
    ctx.on_cleanup(_teardown(lambda: _delete_attachment(ctx, ec2, attachment_id),
                             "InvalidTransitGatewayAttachmentID.NotFound"))
    _shaped(attachment_id, r"tgw-attach-[0-9a-f]{8,17}",
            "the TransitGatewayAttachmentId CreateTransitGatewayVpcAttachment returned")
    _until(ctx, lambda: _attachment_state(ec2, attachment_id), lambda s: s == "available",
           "the transit gateway attachment to become available")

    service = ec2.create_vpc_endpoint_service_configuration(
        NetworkLoadBalancerArns=[lb_arn], AcceptanceRequired=True,
        TagSpecifications=_tags("vpc-endpoint-service", tag_value),
    )["ServiceConfiguration"]
    service_id, service_name = service["ServiceId"], service["ServiceName"]
    ctx.on_cleanup(lambda: _delete_service(ctx, ec2, service_id))
    _shaped(service_id, r"vpce-svc-[0-9a-f]{8,17}",
            "the ServiceId CreateVpcEndpointServiceConfiguration returned")
    assert service_name == f"com.amazonaws.vpce.{ctx.region}.{service_id}", (
        "the endpoint service's ServiceName is not com.amazonaws.vpce.<region>.<service id>"
    )
    ec2.modify_vpc_endpoint_service_permissions(
        ServiceId=service_id, AddAllowedPrincipals=[f"arn:aws:iam::{ctx.account}:root"])

    endpoint_id = ec2.create_vpc_endpoint(
        VpcEndpointType="Interface", VpcId=vpc_id, ServiceName=service_name,
        SubnetIds=[subnet_id], PrivateDnsEnabled=False,
        TagSpecifications=_tags("vpc-endpoint", tag_value),
    )["VpcEndpoint"]["VpcEndpointId"]
    ctx.on_cleanup(_teardown(lambda: _delete_endpoint(ctx, ec2, endpoint_id),
                             "InvalidVpcEndpointId.NotFound"))
    _shaped(endpoint_id, r"vpce-[0-9a-f]{8,17}", "the VpcEndpointId CreateVpcEndpoint returned")
    _until(ctx, lambda: _endpoint_state(ec2, endpoint_id), lambda s: s == "pendingAcceptance",
           "the endpoint to await acceptance")
    _until(ctx, lambda: _connection_state(ec2, service_id, endpoint_id),
           lambda s: s == "pendingAcceptance", "the service to list the pending connection")

    code, message = _error(lambda: ec2.accept_vpc_endpoint_connections(
        ServiceId=service_id, VpcEndpointIds=[], TransitGatewayAttachmentIds=[attachment_id]))
    # An NLB service has no attachment connections, so a live attachment is unknown to it.
    assert code == "InvalidTransitGatewayAttachmentID.NotFound", (
        f"accepting by attachment id gave code {code!r}"
    )
    assert message == f"The transit gateway attachment ID '{attachment_id}' does not exist.", (
        f"accepting by attachment id gave message {message!r}"
    )
    live = _attachment_state(ec2, attachment_id)
    assert live == "available", f"the refused attachment itself reads {live!r}, expected available"
    state = _connection_state(ec2, service_id, endpoint_id)
    assert state == "pendingAcceptance", f"after the refusal the connection reads {state!r}"

    # A pending endpoint can still be provisioning; that one per-item error is retried.
    for attempt in range(10):
        failed = ec2.accept_vpc_endpoint_connections(
            ServiceId=service_id, VpcEndpointIds=[endpoint_id])["Unsuccessful"]
        if [f["Error"]["Code"] for f in failed] != ["Unavailable"]:
            break
        time.sleep(min(2 ** (attempt + 1), 30))
    assert failed == [], f"accepting by endpoint id failed: {failed!r}"
    _until(ctx, lambda: _endpoint_state(ec2, endpoint_id), lambda s: s == "available",
           "the accepted endpoint to become available")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
