"""endpoint-service-permission-removal-keeps-the-accepted-endpoint-connection."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "endpoint-service-permission-removal-keeps-the-accepted-endpoint-connection"
GROUP = "privatelink"
SERVICES = ["ec2", "elbv2"]

_TAG = [{"Key": "sim2real", "Value": "vpce-permission-removal"}]
_CIDR = "10.73.0.0/16"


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
        VpcId=vpc, CidrBlock="10.73.1.0/24", AvailabilityZone=zones[0],
        TagSpecifications=[{"ResourceType": "subnet", "Tags": _TAG}])["Subnet"]["SubnetId"]
    ctx.on_cleanup(_delete_with_dependents(lambda: ec2.delete_subnet(SubnetId=subnet),
                                           "InvalidSubnetID.NotFound"))
    sg = ec2.create_security_group(
        GroupName=ctx.unique_name("sim2real-vpce-perm-"), VpcId=vpc,
        Description="sim2real endpoint service permission removal",
        TagSpecifications=[{"ResourceType": "security-group", "Tags": _TAG}])["GroupId"]
    ctx.on_cleanup(_delete_with_dependents(lambda: ec2.delete_security_group(GroupId=sg),
                                           "InvalidGroup.NotFound"))
    return vpc, subnet, sg


def _nlb_state(elbv2, arn):
    try:
        return elbv2.describe_load_balancers(LoadBalancerArns=[arn])["LoadBalancers"][0]["State"]["Code"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "LoadBalancerNotFound":
            return None
        raise


def _nlb(ctx, elbv2, subnet):
    name = ctx.unique_name("s2r-vpce-nlb-").replace("_", "-")[:32].rstrip("-")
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


def _create_endpoint(ctx, ec2, vpc, subnet, sg, sname):
    """``("created", id)`` for an endpoint AWS made (its delete registered), else ``(code, message)``."""
    try:
        made = ec2.create_vpc_endpoint(
            VpcEndpointType="Interface", VpcId=vpc, ServiceName=sname, SubnetIds=[subnet],
            SecurityGroupIds=[sg], PrivateDnsEnabled=False,
            TagSpecifications=[{"ResourceType": "vpc-endpoint", "Tags": _TAG}])["VpcEndpoint"]
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    eid = made["VpcEndpointId"]

    def delete(e=eid):
        failed = ec2.delete_vpc_endpoints(VpcEndpointIds=[e])["Unsuccessful"]
        failed = [f for f in failed if f["Error"]["Code"] != "InvalidVpcEndpoint.NotFound"]
        if failed:
            raise AssertionError(f"endpoint delete reported {failed!r}")
        _until(lambda: _endpoint_state(ec2, e), lambda s: s in (None, "deleted"),
               "endpoint deletion", 300)

    ctx.on_cleanup(delete)
    assert re.fullmatch(r"vpce-[0-9a-f]{17}", eid), f"endpoint id {eid!r} has no vpce- form"
    return "created", eid


def _endpoint_state(ec2, eid):
    try:
        eps = ec2.describe_vpc_endpoints(VpcEndpointIds=[eid])["VpcEndpoints"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "InvalidVpcEndpointId.NotFound":
            return None
        raise
    return eps[0]["State"] if eps else None


def _connections(ec2, sid):
    out = {}
    pages = ec2.get_paginator("describe_vpc_endpoint_connections").paginate(
        Filters=[{"Name": "service-id", "Values": [sid]}])
    for page in pages:
        for c in page["VpcEndpointConnections"]:
            out[c["VpcEndpointId"]] = c["VpcEndpointState"]
    return out


def _accept(ec2, sid, eid):
    """Accept the connection, retrying while AWS answers that the endpoint is still provisioning."""
    delay = 2.0
    for attempt in range(10):
        failed = ec2.accept_vpc_endpoint_connections(ServiceId=sid, VpcEndpointIds=[eid])["Unsuccessful"]
        if not failed or failed[0]["Error"]["Code"] != "Unavailable" or attempt == 9:
            return failed
        time.sleep(delay)
        delay = min(delay * 2, 30.0)
    return failed


def _principals(ec2, sid):
    return sorted(p["Principal"] for p in ec2.describe_vpc_endpoint_service_permissions(
        ServiceId=sid)["AllowedPrincipals"])


@tags(
    "axis:happy-path",
    "concern:representation",
    "cap:c4",
    "plane:control",
)
def run(ctx) -> None:
    """Removing the allowed principal from an endpoint service does not affect the endpoint
    connection it already accepted: through a hold three times as long as the acceptance took to
    reach the endpoint, the endpoint stays available and the provider lists only it, available.

    Reference: https://docs.aws.amazon.com/vpc/latest/privatelink/configure-endpoint-service.html
    """
    ec2 = ctx.client("ec2")
    elbv2 = ctx.client("elbv2")
    vpc, subnet, sg = _network(ctx, ec2)
    nlb_arn = _nlb(ctx, elbv2, subnet)
    sid, sname = _endpoint_service(ctx, ec2, nlb_arn)
    principal = f"arn:aws:iam::{ctx.account}:root"

    granted = ec2.modify_vpc_endpoint_service_permissions(
        ServiceId=sid, AddAllowedPrincipals=[principal])
    assert granted["ReturnValue"] is True, f"granting the account returned {granted['ReturnValue']!r}"
    _until(lambda: _principals(ec2, sid), lambda p: p == [principal], "the grant to read back", 60)

    outcome, eid = _create_endpoint(ctx, ec2, vpc, subnet, sg, sname)
    assert outcome == "created", f"an endpoint from the allowed account was refused: {(outcome, eid)!r}"
    # The provider can accept only once the endpoint itself has finished provisioning.
    _until(lambda: _endpoint_state(ec2, eid), lambda s: s == "pendingAcceptance",
           "the endpoint to await acceptance", 600)
    _until(lambda: _connections(ec2, sid), lambda c: c.get(eid) == "pendingAcceptance",
           "the connection request to reach the provider", 120)
    accepted_at = time.monotonic()
    failed = _accept(ec2, sid, eid)
    assert failed == [], f"accepting the connection reported {failed!r}"
    _until(lambda: _endpoint_state(ec2, eid), lambda s: s == "available", "the endpoint available", 600)
    # A connection change took this long to reach the endpoint; a later one must be given longer.
    hold_s = min(240.0, max(15.0, 3 * (time.monotonic() - accepted_at)))

    removed = ec2.modify_vpc_endpoint_service_permissions(
        ServiceId=sid, RemoveAllowedPrincipals=[principal])
    assert removed["ReturnValue"] is True, f"removing the account returned {removed['ReturnValue']!r}"
    _until(lambda: _principals(ec2, sid), lambda p: p == [], "the removal to read back", 60)

    reads, pause = 0, 2.0
    hold_until = time.monotonic() + hold_s
    while True:
        state, conns = _endpoint_state(ec2, eid), _connections(ec2, sid)
        reads += 1
        assert state == "available", (
            f"{reads} read(s) after the permission was removed the accepted endpoint reported "
            f"{state!r}, expected 'available'"
        )
        assert conns == {eid: "available"}, (
            f"{reads} read(s) after the permission was removed the provider listed connections "
            f"{conns!r}, expected only the accepted endpoint, available"
        )
        if time.monotonic() >= hold_until:
            break
        # Every read across the hold must agree; the reads back off from 2 s.
        time.sleep(pause)
        pause = min(pause * 1.5, 10.0)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
