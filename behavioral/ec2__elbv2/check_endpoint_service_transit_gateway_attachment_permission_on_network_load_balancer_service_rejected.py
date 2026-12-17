"""endpoint-service-transit-gateway-attachment-permission-on-network-load-balancer-service-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "endpoint-service-transit-gateway-attachment-permission-on-network-load-balancer-service-rejected"
GROUP = "privatelink"
SERVICES = ["ec2", "elbv2"]

_TAG = [{"Key": "sim2real", "Value": "vpce-permission-rules"}]
_CIDR = "10.74.0.0/16"


def _teardown(undo, *not_found):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _delete_with_dependents(fn, *not_found):
    """Retry a VPC-scoped delete while a released network interface still holds it."""

    def run_undo():
        delay = 2.0
        for attempt in range(10):
            try:
                fn()
                return
            except ClientError as exc:
                code = exc.response["Error"]["Code"]
                if code in not_found:
                    return
                if code != "DependencyViolation" or attempt == 9:
                    raise
            time.sleep(delay)
            delay = min(delay * 2, 60.0)

    return run_undo


def _until(read, done, what, budget_s):
    """Poll ``read()`` until ``done(value)``, backing off from 2 s; raise naming the last value."""
    deadline = time.monotonic() + budget_s
    delay = 2.0
    value = read()
    while not done(value):
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached within {budget_s:.0f} s; last read {value!r}")
        time.sleep(delay)
        delay = min(delay * 1.5, 10.0)
        value = read()
    return value


def _network(ctx, ec2):
    vpc = ec2.create_vpc(
        CidrBlock=_CIDR, TagSpecifications=[{"ResourceType": "vpc", "Tags": _TAG}])["Vpc"]["VpcId"]
    ctx.on_cleanup(_delete_with_dependents(lambda: ec2.delete_vpc(VpcId=vpc), "InvalidVpcID.NotFound"))
    zones = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]},
                 {"Name": "zone-type", "Values": ["availability-zone"]}])["AvailabilityZones"])
    assert zones, "the Region reported no available Availability Zone"
    subnet = ec2.create_subnet(
        VpcId=vpc, CidrBlock="10.74.1.0/24", AvailabilityZone=zones[0],
        TagSpecifications=[{"ResourceType": "subnet", "Tags": _TAG}])["Subnet"]["SubnetId"]
    ctx.on_cleanup(_delete_with_dependents(lambda: ec2.delete_subnet(SubnetId=subnet),
                                           "InvalidSubnetID.NotFound"))
    return vpc, subnet


def _nlb_state(elbv2, arn):
    try:
        return elbv2.describe_load_balancers(LoadBalancerArns=[arn])["LoadBalancers"][0]["State"]["Code"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "LoadBalancerNotFound":
            return None
        raise


def _nlb(ctx, elbv2, subnet):
    name = ctx.unique_name("s2r-vpce-rule-").replace("_", "-")[:32].rstrip("-")
    arn = elbv2.create_load_balancer(
        Name=name, Type="network", Scheme="internal", Subnets=[subnet],
        Tags=_TAG)["LoadBalancers"][0]["LoadBalancerArn"]

    def delete(a=arn):
        elbv2.delete_load_balancer(LoadBalancerArn=a)
        _until(lambda: _nlb_state(elbv2, a), lambda s: s is None, "the NLB deletion", 300)

    ctx.on_cleanup(_teardown(delete, "LoadBalancerNotFound"))
    assert re.fullmatch(
        rf"arn:[^:]+:elasticloadbalancing:{re.escape(ctx.region)}:{ctx.account}:"
        rf"loadbalancer/net/{re.escape(name)}/[0-9a-f]+", arn), f"NLB ARN {arn!r} has an unexpected form"
    _until(lambda: _nlb_state(elbv2, arn), lambda s: s == "active", "the NLB active", 600)
    return arn


def _endpoint_service(ctx, ec2, nlb_arn):
    svc = ec2.create_vpc_endpoint_service_configuration(
        NetworkLoadBalancerArns=[nlb_arn], AcceptanceRequired=True,
        TagSpecifications=[{"ResourceType": "vpc-endpoint-service", "Tags": _TAG}])["ServiceConfiguration"]
    sid, sname = svc["ServiceId"], svc["ServiceName"]

    def delete(s=sid):
        failed = ec2.delete_vpc_endpoint_service_configurations(ServiceIds=[s])["Unsuccessful"]
        failed = [f for f in failed if f["Error"]["Code"] != "InvalidVpcEndpointService.NotFound"]
        if failed:
            raise AssertionError(f"endpoint service delete reported {failed!r}")

    ctx.on_cleanup(delete)
    assert re.fullmatch(r"vpce-svc-[0-9a-f]{17}", sid), f"service id {sid!r} has no vpce-svc- form"
    assert sname == f"com.amazonaws.vpce.{ctx.region}.{sid}", f"service name {sname!r} does not name {sid!r}"
    return sid, sname


def _refusal(fn):
    """``(code, message)`` of the ClientError ``fn`` raises; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected the permission change to be refused, but it returned {result!r}")


def _principals(ec2, sid):
    return {(p["Principal"], p.get("PermissionType")) for p in
            ec2.describe_vpc_endpoint_service_permissions(ServiceId=sid)["AllowedPrincipals"]}


@tags(
    "axis:rejection",
    "concern:negative-classes",
    "cap:c5",
    "plane:control",
)
def run(ctx) -> None:
    """An endpoint service in front of a Network Load Balancer grants the account the vpc-endpoint
    permission type but refuses the same principal the transit-gateway-attachment type with
    InvalidParameter, and lists only the vpc-endpoint grant afterwards.
    """
    ec2 = ctx.client("ec2")
    elbv2 = ctx.client("elbv2")
    _vpc, subnet = _network(ctx, ec2)
    nlb_arn = _nlb(ctx, elbv2, subnet)
    sid, _sname = _endpoint_service(ctx, ec2, nlb_arn)
    root = f"arn:aws:iam::{ctx.account}:root"

    granted = ec2.modify_vpc_endpoint_service_permissions(
        ServiceId=sid, AddAllowedPrincipals=[root], PermissionType="vpc-endpoint")
    assert granted["ReturnValue"] is True, f"granting the account returned {granted['ReturnValue']!r}"

    refused = _refusal(lambda: ec2.modify_vpc_endpoint_service_permissions(
        ServiceId=sid, AddAllowedPrincipals=[root], PermissionType="transit-gateway-attachment"))
    assert refused == ("InvalidParameter", "PermissionType transit-gateway-attachment is only "
                       "supported for GatewayLoadBalancer endpoint services."), (
        f"the transit-gateway-attachment grant on a Network Load Balancer service was refused with "
        f"{refused!r}, expected InvalidParameter for the permission type"
    )

    deadline = time.monotonic() + 60
    listed = _principals(ec2, sid)
    while listed != {(root, "vpc-endpoint")} and time.monotonic() < deadline:
        time.sleep(2)
        listed = _principals(ec2, sid)
    assert listed == {(root, "vpc-endpoint")}, (
        f"after the refused grant the service listed {len(listed)} permission(s) {sorted(t for _, t in listed)!r}, "
        f"expected only the account's vpc-endpoint grant"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
