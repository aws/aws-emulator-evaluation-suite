"""removing-the-host-region-from-an-endpoint-service-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "removing-the-host-region-from-an-endpoint-service-rejected"
GROUP = "endpoint-services"
SERVICES = ["ec2", "elbv2"]

_LABEL = [{"Key": "sim2real", "Value": "endpoint-service-host-region"}]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises unless it is ``not_found``."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; a success raises AssertionError."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _until(read, ok, what: str, budget_s: float):
    """Poll ``read()`` until ``ok(value)``; raise naming ``what`` and the last value."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if ok(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} did not hold within {budget_s}s; last read {value!r}")
        time.sleep(2)


def _nlb_state(elbv2, arn: str) -> str:
    try:
        return elbv2.describe_load_balancers(LoadBalancerArns=[arn])["LoadBalancers"][0][
            "State"]["Code"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "LoadBalancerNotFound":
            return "gone"
        raise


def _delete_nlb(elbv2, arn: str) -> None:
    elbv2.delete_load_balancer(LoadBalancerArn=arn)
    _until(lambda: _nlb_state(elbv2, arn), lambda s: s == "gone",
           "the load balancer deleting", budget_s=300.0)


def _delete_subnet(ec2, subnet_id: str) -> None:
    """Delete the subnet, waiting out the load balancer's network interfaces as they release."""
    for attempt in range(10):
        try:
            ec2.delete_subnet(SubnetId=subnet_id)
            return
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "DependencyViolation" or attempt == 9:
                raise
        _until(lambda: ec2.describe_network_interfaces(Filters=[
            {"Name": "subnet-id", "Values": [subnet_id]}])["NetworkInterfaces"],
               lambda enis: enis == [], f"network interfaces leaving {subnet_id}", 120.0)


def _delete_service(ec2, service_id: str) -> None:
    left = ec2.delete_vpc_endpoint_service_configurations(ServiceIds=[service_id]).get(
        "Unsuccessful", [])
    codes = [u["Error"]["Code"] for u in left]
    if codes and codes != ["InvalidVpcEndpointService.NotFound"]:
        raise AssertionError(f"DeleteVpcEndpointServiceConfigurations left {left!r}")


def _service(ec2, service_id: str) -> dict:
    return ec2.describe_vpc_endpoint_service_configurations(
        ServiceIds=[service_id])["ServiceConfigurations"][0]


def _zone(ec2) -> str:
    zones = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(Filters=[
        {"Name": "state", "Values": ["available"]},
        {"Name": "zone-type", "Values": ["availability-zone"]}])["AvailabilityZones"])
    assert zones, "this Region reports no available Availability Zone"
    return zones[0]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """An endpoint service refuses to drop the Region that hosts it from its supported Regions;
    the host Region stays supported, and a valid modification of the same service applies.

    Reference: https://docs.aws.amazon.com/vpc/latest/privatelink/configure-endpoint-service.html
    """
    ec2 = ctx.client("ec2")
    elbv2 = ctx.client("elbv2")
    name = ctx.unique_name("sim2real-xsvc-esr-")

    vpc_id = ec2.create_vpc(CidrBlock="10.86.0.0/16", TagSpecifications=[
        {"ResourceType": "vpc", "Tags": _LABEL}])["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_vpc(VpcId=vpc_id), "InvalidVpcID.NotFound"))
    assert re.fullmatch(r"vpc-[0-9a-f]{8,17}", vpc_id), "CreateVpc answered an id not shaped vpc-<hex>"
    subnet_id = ec2.create_subnet(VpcId=vpc_id, CidrBlock="10.86.1.0/24",
                                  AvailabilityZone=_zone(ec2), TagSpecifications=[
                                      {"ResourceType": "subnet", "Tags": _LABEL}])["Subnet"]["SubnetId"]
    ctx.on_cleanup(_teardown(lambda: _delete_subnet(ec2, subnet_id), "InvalidSubnetID.NotFound"))
    assert re.fullmatch(r"subnet-[0-9a-f]{8,17}", subnet_id), (
        "CreateSubnet answered an id not shaped subnet-<hex>")

    nlb_name = name[:32].rstrip("-")
    nlb_arn = elbv2.create_load_balancer(
        Name=nlb_name, Type="network", Scheme="internal", Subnets=[subnet_id],
        Tags=_LABEL)["LoadBalancers"][0]["LoadBalancerArn"]
    ctx.on_cleanup(_teardown(lambda: _delete_nlb(elbv2, nlb_arn), "LoadBalancerNotFound"))
    nlb_shape = (rf"arn:[^:]+:elasticloadbalancing:{re.escape(ctx.region)}:{ctx.account}:"
                 rf"loadbalancer/net/{re.escape(nlb_name)}/[0-9a-f]+")
    assert re.fullmatch(nlb_shape, nlb_arn), (
        "CreateLoadBalancer answered an ARN not naming this Region's network load balancer")
    left = ctx.time_left()
    left = 900.0 if left is None else left
    _until(lambda: _nlb_state(elbv2, nlb_arn), lambda s: s == "active",
           "the internal network load balancer becoming active",
           budget_s=max(60.0, min(600.0, left - 420.0)))

    service_id = ec2.create_vpc_endpoint_service_configuration(
        NetworkLoadBalancerArns=[nlb_arn], AcceptanceRequired=True,
        TagSpecifications=[{"ResourceType": "vpc-endpoint-service", "Tags": _LABEL}],
    )["ServiceConfiguration"]["ServiceId"]
    ctx.on_cleanup(lambda: _delete_service(ec2, service_id))
    assert re.fullmatch(r"vpce-svc-[0-9a-f]{8,17}", service_id), (
        "CreateVpcEndpointServiceConfiguration answered an id not shaped vpce-svc-<hex>")

    before = _service(ec2, service_id)
    regions = sorted(r["Region"] for r in before.get("SupportedRegions", []))
    assert regions == [ctx.region], f"a new service supports {regions!r}, not only its host"

    accepted = ec2.modify_vpc_endpoint_service_configuration(
        ServiceId=service_id, AcceptanceRequired=False)
    assert accepted["Return"] is True, f"the valid modification answered {accepted!r}"

    got = _refusal(lambda: ec2.modify_vpc_endpoint_service_configuration(
        ServiceId=service_id, RemoveSupportedRegions=[ctx.region]))
    expected = f"Cannot remove service region {ctx.region} from {service_id}"
    assert got == ("InvalidParameter", expected), (
        f"removing the host Region answered {got!r}")

    after = _until(lambda: _service(ec2, service_id),
                   lambda s: s["AcceptanceRequired"] is False,
                   "the accepted modification reading back", budget_s=60.0)
    kept = sorted(r["Region"] for r in after.get("SupportedRegions", []))
    assert kept == [ctx.region], f"after the refusal the service supports {kept!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
