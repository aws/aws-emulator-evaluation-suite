"""describe-deleted-load-balancer-policy-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "describe-deleted-load-balancer-policy-rejected"
GROUP = "policies"
SERVICES = ["elb"]

_MARK = [{"Key": "sim2real", "Value": "elb-policy-gone"}]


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


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """After DeleteLoadBalancerPolicy, DescribeLoadBalancerPolicies naming that policy is refused
    with PolicyNotFound while a sibling policy on the same load balancer still describes, and the
    deleted name can be created again."""
    elb = ctx.client("elb")
    lb = _internal_lb(ctx, 64)
    doomed = ctx.unique_name("sim2real-gone-")
    kept = ctx.unique_name("sim2real-kept-")
    for policy in (doomed, kept):
        elb.create_load_balancer_policy(
            LoadBalancerName=lb, PolicyName=policy, PolicyTypeName="ProxyProtocolPolicyType",
            PolicyAttributes=[{"AttributeName": "ProxyProtocol", "AttributeValue": "true"}])
        ctx.on_cleanup(lambda p=policy: _swallow_missing(
            lambda: elb.delete_load_balancer_policy(LoadBalancerName=lb, PolicyName=p),
            "LoadBalancerNotFound"))

    before = elb.describe_load_balancer_policies(
        LoadBalancerName=lb, PolicyNames=[doomed])["PolicyDescriptions"]
    assert [d["PolicyName"] for d in before] == [doomed], (
        f"before the delete, describing {doomed!r} returned {[d['PolicyName'] for d in before]!r}")

    elb.delete_load_balancer_policy(LoadBalancerName=lb, PolicyName=doomed)

    got = _refusal(lambda: elb.describe_load_balancer_policies(
        LoadBalancerName=lb, PolicyNames=[doomed]))
    expected = ("PolicyNotFound", f"There is no policy with name {doomed} for load balancer {lb}")
    assert got == expected, f"describing the deleted policy gave {got!r}, expected {expected!r}"

    sibling = elb.describe_load_balancer_policies(
        LoadBalancerName=lb, PolicyNames=[kept])["PolicyDescriptions"]
    assert [d["PolicyName"] for d in sibling] == [kept], (
        f"the kept policy {kept!r} described as {[d['PolicyName'] for d in sibling]!r}")
    listed = {d["PolicyName"] for d in elb.describe_load_balancer_policies(
        LoadBalancerName=lb)["PolicyDescriptions"]}
    assert kept in listed and doomed not in listed, (
        f"after the delete the listing holds kept={kept in listed!r} deleted={doomed in listed!r}")

    elb.create_load_balancer_policy(
        LoadBalancerName=lb, PolicyName=doomed, PolicyTypeName="ProxyProtocolPolicyType",
        PolicyAttributes=[{"AttributeName": "ProxyProtocol", "AttributeValue": "false"}])
    again = elb.describe_load_balancer_policies(
        LoadBalancerName=lb, PolicyNames=[doomed])["PolicyDescriptions"]
    values = [a["AttributeValue"] for d in again for a in d["PolicyAttributeDescriptions"]
              if a["AttributeName"] == "ProxyProtocol"]
    assert values == ["false"], f"the re-created {doomed!r} reads ProxyProtocol {values!r}, expected ['false']"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
