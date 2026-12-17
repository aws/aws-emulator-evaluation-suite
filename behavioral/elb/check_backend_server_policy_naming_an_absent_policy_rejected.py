"""backend-server-policy-naming-an-absent-policy-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "backend-server-policy-naming-an-absent-policy-rejected"
GROUP = "backend-policies"
SERVICES = ["elb"]

_MARK = [{"Key": "sim2real", "Value": "elb-backend-policy"}]


def _swallow_missing(call, *missing: str):
    """Run one teardown call; only the resource's own not-found codes count as already gone."""
    try:
        call()
    except ClientError as exc:
        if exc.response["Error"]["Code"] not in missing:
            raise


def _refusal(call):
    """``(code, message)`` of the error ``call`` raises; a success raises, naming what came back."""
    try:
        result = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {str(result)[:300]!r}")


def _wait_vpc_free_of_interfaces(ec2, vpc_id: str, budget_s: float = 420.0) -> None:
    """Load balancer nodes leave their interfaces behind briefly after deletion; wait them out."""
    deadline = time.monotonic() + budget_s
    pause = 2.0
    while True:
        enis = ec2.describe_network_interfaces(
            Filters=[{"Name": "vpc-id", "Values": [vpc_id]}])["NetworkInterfaces"]
        if not enis:
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"{len(enis)} interface(s) still in the VPC after {budget_s}s")
        time.sleep(pause)
        pause = min(pause * 1.5, 15.0)


def _delete_lb_and_wait(elb, name: str) -> None:
    _swallow_missing(lambda: elb.delete_load_balancer(LoadBalancerName=name), "LoadBalancerNotFound")
    deadline = time.monotonic() + 90
    while True:
        try:
            elb.describe_load_balancers(LoadBalancerNames=[name])
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "LoadBalancerNotFound":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"load balancer {name} still described 90 s after its delete")
        time.sleep(2)


def _internal_lb(ctx, cidr_octet: int) -> str:
    """An internal load balancer with one TCP listener in a tagged VPC the check owns."""
    ec2 = ctx.client("ec2")
    elb = ctx.client("elb")
    zones = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]}])["AvailabilityZones"])
    assert zones, f"no available zone in {ctx.region}"
    vpc_id = ec2.create_vpc(
        CidrBlock=f"10.{cidr_octet}.0.0/16",
        TagSpecifications=[{"ResourceType": "vpc", "Tags": _MARK}])["Vpc"]["VpcId"]
    ctx.on_cleanup(lambda: _swallow_missing(
        lambda: ec2.delete_vpc(VpcId=vpc_id), "InvalidVpcID.NotFound"))
    assert re.fullmatch(r"vpc-[0-9a-f]+", vpc_id), f"CreateVpc returned VpcId {vpc_id!r}"
    subnet_id = ec2.create_subnet(
        VpcId=vpc_id, CidrBlock=f"10.{cidr_octet}.8.0/24", AvailabilityZone=zones[0],
        TagSpecifications=[{"ResourceType": "subnet", "Tags": _MARK}])["Subnet"]["SubnetId"]
    ctx.on_cleanup(lambda: _swallow_missing(
        lambda: ec2.delete_subnet(SubnetId=subnet_id), "InvalidSubnetID.NotFound"))
    assert re.fullmatch(r"subnet-[0-9a-f]+", subnet_id), (
        f"CreateSubnet returned SubnetId {subnet_id!r}")
    group_id = ec2.create_security_group(
        GroupName=ctx.unique_name("sim2real-polsg-"), Description="sim2real policy check",
        VpcId=vpc_id,
        TagSpecifications=[{"ResourceType": "security-group", "Tags": _MARK}])["GroupId"]
    ctx.on_cleanup(lambda: _swallow_missing(
        lambda: ec2.delete_security_group(GroupId=group_id), "InvalidGroup.NotFound"))
    assert re.fullmatch(r"sg-[0-9a-f]+", group_id), (
        f"CreateSecurityGroup returned GroupId {group_id!r}")
    ctx.on_cleanup(lambda: _wait_vpc_free_of_interfaces(ec2, vpc_id))
    name = ctx.unique_name("sim2real-pol-")
    elb.create_load_balancer(
        LoadBalancerName=name, Scheme="internal", Subnets=[subnet_id],
        SecurityGroups=[group_id], Tags=_MARK,
        Listeners=[{"Protocol": "TCP", "LoadBalancerPort": 7443,
                    "InstanceProtocol": "TCP", "InstancePort": 8443}])
    ctx.on_cleanup(lambda: _delete_lb_and_wait(elb, name))
    return name


def _backend(elb, lb: str) -> list:
    described = elb.describe_load_balancers(LoadBalancerNames=[lb])["LoadBalancerDescriptions"]
    assert len(described) == 1, f"describing {lb!r} returned {len(described)} descriptions"
    return described[0]["BackendServerDescriptions"]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """SetLoadBalancerPoliciesForBackendServer naming a policy the load balancer lacks is refused
    with PolicyNotFound and leaves the instance port unassociated; the same call with a created
    policy shows in BackendServerDescriptions, and an empty list clears it again."""
    elb = ctx.client("elb")
    lb = _internal_lb(ctx, 65)
    port = 8443
    policy = ctx.unique_name("sim2real-bsp-")
    elb.create_load_balancer_policy(
        LoadBalancerName=lb, PolicyName=policy, PolicyTypeName="ProxyProtocolPolicyType",
        PolicyAttributes=[{"AttributeName": "ProxyProtocol", "AttributeValue": "true"}])
    ctx.on_cleanup(lambda: _swallow_missing(
        lambda: elb.delete_load_balancer_policy(LoadBalancerName=lb, PolicyName=policy),
        "LoadBalancerNotFound"))
    fresh = _backend(elb, lb)
    assert fresh == [], f"a fresh load balancer has backend policies {fresh!r}"

    missing = ctx.unique_name("sim2real-nobsp-")
    got = _refusal(lambda: elb.set_load_balancer_policies_for_backend_server(
        LoadBalancerName=lb, InstancePort=port, PolicyNames=[missing]))
    expected = ("PolicyNotFound", f"There is no policy with name {missing} for load balancer {lb}")
    assert got == expected, f"naming an absent policy gave {got!r}, expected {expected!r}"
    after_refusal = _backend(elb, lb)
    assert after_refusal == [], f"the refused call still associated {after_refusal!r}"

    elb.set_load_balancer_policies_for_backend_server(
        LoadBalancerName=lb, InstancePort=port, PolicyNames=[policy])
    ctx.on_cleanup(lambda: _swallow_missing(
        lambda: elb.set_load_balancer_policies_for_backend_server(
            LoadBalancerName=lb, InstancePort=port, PolicyNames=[]),
        "LoadBalancerNotFound"))
    applied = _backend(elb, lb)
    assert applied == [{"InstancePort": port, "PolicyNames": [policy]}], (
        f"after enabling {policy!r} on port {port} the backend descriptions are {applied!r}")

    elb.set_load_balancer_policies_for_backend_server(
        LoadBalancerName=lb, InstancePort=port, PolicyNames=[])
    cleared = _backend(elb, lb)
    assert cleared == [], f"after an empty policy list the backend descriptions are {cleared!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
