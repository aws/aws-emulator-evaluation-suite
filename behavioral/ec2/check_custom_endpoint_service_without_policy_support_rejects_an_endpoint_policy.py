"""custom-endpoint-service-without-policy-support-rejects-an-endpoint-policy."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "custom-endpoint-service-without-policy-support-rejects-an-endpoint-policy"
GROUP = "endpoint-policies"
SERVICES = ["ec2"]

_VPC_CIDR = "10.223.0.0/16"


def _refusal(fn):
    """(code, message) of the ClientError ``fn`` raises; a success raises with what came back."""
    try:
        got = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {got!r}")


def _retry_free(delete, what, codes):
    """Run ``delete``; ``codes`` mean already gone, a DependencyViolation is waited out with backoff."""
    for attempt in range(10):
        try:
            delete()
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code in codes:
                return
            if code != "DependencyViolation" or attempt == 9:
                raise
        time.sleep(min(2 ** attempt, 30))
    raise AssertionError(f"{what} still had dependencies after 10 attempts")


def _until(read, done, what, budget_s):
    """Poll ``read()`` until ``done(value)``; raises naming the last value on timeout."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached within {budget_s:.0f}s; last read {value!r}")
        time.sleep(2)


def _shaped(value, pattern, what):
    """Return ``value`` once it fully matches ``pattern``; raises naming ``what`` otherwise."""
    assert isinstance(value, str) and re.fullmatch(pattern, value), (
        f"{what} must match {pattern!r}, got {value!r}"
    )
    return value


def _id(value, prefix):
    return _shaped(value, rf"{prefix}-[0-9a-f]{{8,17}}", f"the {prefix} id")


def _tags(kind, name):
    return [{"ResourceType": kind, "Tags": [{"Key": "Name", "Value": name}, {"Key": "sim2real", "Value": CHECK}]}]


def _delete_nlb(elbv2, arn):
    try:
        elbv2.delete_load_balancer(LoadBalancerArn=arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "LoadBalancerNotFound":
            raise
        return
    elbv2.get_waiter("load_balancers_deleted").wait(
        LoadBalancerArns=[arn], WaiterConfig={"Delay": 2, "MaxAttempts": 150}
    )


def _delete_service(ec2, service_id):
    failed = ec2.delete_vpc_endpoint_service_configurations(ServiceIds=[service_id])["Unsuccessful"]
    left = [f for f in failed if f["Error"]["Code"] != "InvalidVpcEndpointService.NotFound"]
    if left:
        raise AssertionError(f"endpoint service delete failed: {left!r}")


def _delete_endpoint(ec2, endpoint_id):
    failed = ec2.delete_vpc_endpoints(VpcEndpointIds=[endpoint_id])["Unsuccessful"]
    left = [f for f in failed if f["Error"]["Code"] != "InvalidVpcEndpoint.NotFound"]
    if left:
        raise AssertionError(f"endpoint delete failed: {left!r}")


def _create_endpoint(ctx, ec2, **request):
    """Create a VPC endpoint and register its delete at once, also when a refusal was expected."""
    endpoint_id = ec2.create_vpc_endpoint(**request)["VpcEndpoint"]["VpcEndpointId"]
    ctx.on_cleanup(lambda: _delete_endpoint(ec2, endpoint_id))
    return endpoint_id


def _service_details(ec2, names):
    found = {}
    for page in ec2.get_paginator("describe_vpc_endpoint_services").paginate(ServiceNames=names):
        for d in page["ServiceDetails"]:
            found[d["ServiceName"]] = d
    return found


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A load-balancer endpoint service reports VpcEndpointPolicySupported false, so an interface
    endpoint to it with a custom policy is refused, while the S3 gateway, reporting true, accepts it.
    """
    ec2 = ctx.client("ec2")
    elbv2 = ctx.client("elbv2")
    zone = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]}])["AvailabilityZones"])
    assert zone, "the region reported no available zone"

    vpc_id = ec2.create_vpc(
        CidrBlock=_VPC_CIDR, TagSpecifications=_tags("vpc", ctx.unique_name("sim2real-eps-"))
    )["Vpc"]["VpcId"]
    ctx.on_cleanup(lambda: _retry_free(lambda: ec2.delete_vpc(VpcId=vpc_id), vpc_id, ("InvalidVpcID.NotFound",)))
    _id(vpc_id, "vpc")
    subnet_id = ec2.create_subnet(
        VpcId=vpc_id, CidrBlock="10.223.1.0/24", AvailabilityZone=zone[0],
        TagSpecifications=_tags("subnet", ctx.unique_name("sim2real-eps-")),
    )["Subnet"]["SubnetId"]
    ctx.on_cleanup(lambda: _retry_free(
        lambda: ec2.delete_subnet(SubnetId=subnet_id), subnet_id, ("InvalidSubnetID.NotFound",)))
    _id(subnet_id, "subnet")
    table_id = ec2.create_route_table(
        VpcId=vpc_id, TagSpecifications=_tags("route-table", ctx.unique_name("sim2real-eps-"))
    )["RouteTable"]["RouteTableId"]
    ctx.on_cleanup(lambda: _retry_free(
        lambda: ec2.delete_route_table(RouteTableId=table_id), table_id, ("InvalidRouteTableID.NotFound",)))
    _id(table_id, "rtb")

    nlb_arn = elbv2.create_load_balancer(
        Name=ctx.unique_name("sim2real-eps-")[:32], Subnets=[subnet_id], Scheme="internal",
        Type="network", IpAddressType="ipv4", Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["LoadBalancers"][0]["LoadBalancerArn"]
    ctx.on_cleanup(lambda: _delete_nlb(elbv2, nlb_arn))
    _shaped(nlb_arn, rf"arn:[^:]+:elasticloadbalancing:{re.escape(ctx.region)}:{re.escape(ctx.account)}"
            r":loadbalancer/net/[A-Za-z0-9-]{1,32}/[0-9a-f]{16}", "the load balancer ARN")
    _until(lambda: elbv2.describe_load_balancers(LoadBalancerArns=[nlb_arn])["LoadBalancers"][0]["State"]["Code"],
           lambda s: s == "active", "load balancer active", 600)

    config = ec2.create_vpc_endpoint_service_configuration(
        NetworkLoadBalancerArns=[nlb_arn], AcceptanceRequired=True,
        TagSpecifications=_tags("vpc-endpoint-service", ctx.unique_name("sim2real-eps-")),
    )["ServiceConfiguration"]
    service_id, own_name = config["ServiceId"], config["ServiceName"]
    ctx.on_cleanup(lambda: _delete_service(ec2, service_id))
    _id(service_id, "vpce-svc")
    _shaped(own_name, rf"com\.amazonaws\.vpce\.{re.escape(ctx.region)}\.{re.escape(service_id)}", "the service name")

    s3_name = f"com.amazonaws.{ctx.region}.s3"
    details = _until(lambda: _service_details(ec2, [own_name, s3_name]),
                     lambda d: set(d) == {own_name, s3_name}, "both services listed", 60)
    flags = {"own": details[own_name]["VpcEndpointPolicySupported"],
             "s3": details[s3_name]["VpcEndpointPolicySupported"]}
    assert flags == {"own": False, "s3": True}, f"policy support must be own=False, s3=True, got {flags!r}"

    policy = json.dumps({"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"AWS": f"arn:aws:iam::{ctx.account}:root"},
        "Action": "*", "Resource": "*"}]})

    got = _refusal(lambda: _create_endpoint(
        ctx, ec2, VpcEndpointType="Interface", VpcId=vpc_id, ServiceName=own_name, SubnetIds=[subnet_id],
        PolicyDocument=policy, TagSpecifications=_tags("vpc-endpoint", ctx.unique_name("sim2real-eps-")),
    ))
    want = ("InvalidParameter", f"Service {own_name} only supports the full-access endpoint policy.")
    assert got == want, f"a custom policy on the own-service endpoint must be refused {want!r}, got {got!r}"
    pages = ec2.get_paginator("describe_vpc_endpoints").paginate(
        Filters=[{"Name": "vpc-id", "Values": [vpc_id]}, {"Name": "service-name", "Values": [own_name]}])
    stray = [e["VpcEndpointId"] for p in pages for e in p["VpcEndpoints"] if e["State"] != "deleted"]
    assert stray == [], f"the refused request must create no endpoint, found {len(stray)}"

    dry = _refusal(lambda: ec2.create_vpc_endpoint(
        VpcEndpointType="Interface", VpcId=vpc_id, ServiceName=own_name, SubnetIds=[subnet_id], DryRun=True,
    ))
    assert dry == ("DryRunOperation", "Request would have succeeded, but DryRun flag is set."), (
        f"the same endpoint without a policy must pass its dry run, got {dry!r}"
    )

    gateway_id = _create_endpoint(
        ctx, ec2, VpcEndpointType="Gateway", VpcId=vpc_id, ServiceName=s3_name, RouteTableIds=[table_id],
        PolicyDocument=policy, TagSpecifications=_tags("vpc-endpoint", ctx.unique_name("sim2real-eps-")),
    )
    _id(gateway_id, "vpce")
    stored = _until(lambda: ec2.describe_vpc_endpoints(VpcEndpointIds=[gateway_id])["VpcEndpoints"][0],
                    lambda e: e["State"] == "available", "gateway endpoint available", 120)
    assert json.loads(stored["PolicyDocument"]) == json.loads(policy), (
        f"the S3 gateway endpoint must store the custom policy, got {stored['PolicyDocument']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
