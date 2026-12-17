"""delete-subnet-under-a-deletion-protected-nlb-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "delete-subnet-under-a-deletion-protected-nlb-rejected"
GROUP = "deletion-protection"
SERVICES = ["ec2", "elbv2"]

_NET = "10.87.0.0/16"
_CIDR = "10.87.30.0/24"


def _tagged(kind: str, name: str) -> list:
    return [{"ResourceType": kind,
             "Tags": [{"Key": "sim2real", "Value": CHECK}, {"Key": "Name", "Value": name}]}]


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


def _refusal(fn) -> tuple:
    """``(code, message)`` of the error ``fn`` raises; an unexpected success raises instead."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected a refusal, but the call succeeded: {answer!r}")


def _wait_for(read, done, what: str, *, budget_s: float):
    """Read until ``done(value)``; raise naming the last value when the budget runs out."""
    deadline = time.monotonic() + budget_s
    value = None
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached in {budget_s:.0f}s; last read {value!r}")
        time.sleep(2)


def _balancer_interfaces(ec2, subnet: str, marker: str) -> list:
    return ec2.describe_network_interfaces(
        Filters=[{"Name": "subnet-id", "Values": [subnet]},
                 {"Name": "description", "Values": [marker]}])["NetworkInterfaces"]


def _unprotect_and_delete(elb, ec2, arn: str, subnet: str, marker: str) -> None:
    elb.modify_load_balancer_attributes(LoadBalancerArn=arn, Attributes=[
        {"Key": "deletion_protection.enabled", "Value": "false"}])
    elb.delete_load_balancer(LoadBalancerArn=arn)
    _wait_for(lambda: _balancer_interfaces(ec2, subnet, marker), lambda n: not n,
              "balancer interface released", budget_s=420)


def _protection(elb, arn: str) -> str:
    attrs = elb.describe_load_balancer_attributes(LoadBalancerArn=arn)["Attributes"]
    return {a["Key"]: a["Value"] for a in attrs}["deletion_protection.enabled"]


@tags("axis:rejection", "cap:c4", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """An NLB with deletion protection on refuses DeleteLoadBalancer (OperationNotPermitted) and keeps
    its subnet interface, so DeleteSubnet fails DependencyViolation until protection is off.

    Reference: https://docs.aws.amazon.com/elasticloadbalancing/latest/network/edit-load-balancer-attributes.html#deletion-protection
    """
    ec2 = ctx.client("ec2")
    elb = ctx.client("elbv2")
    name = ctx.unique_name("sim2real-xsvc-dp-")[:32].rstrip("-")

    vpc = ec2.create_vpc(CidrBlock=_NET, TagSpecifications=_tagged("vpc", name))["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_vpc(VpcId=vpc), "InvalidVpcID.NotFound"))
    assert re.fullmatch(r"vpc-[0-9a-f]{8,17}", vpc), f"create_vpc returned id {vpc!r}"
    zone = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]},
                 {"Name": "zone-type", "Values": ["availability-zone"]}])["AvailabilityZones"])
    assert zone, "the region reports no available availability zone"
    subnet = ec2.create_subnet(VpcId=vpc, CidrBlock=_CIDR, AvailabilityZone=zone[0],
                               TagSpecifications=_tagged("subnet", name))["Subnet"]["SubnetId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_subnet(SubnetId=subnet),
                             "InvalidSubnetID.NotFound"))
    assert re.fullmatch(r"subnet-[0-9a-f]{8,17}", subnet), f"create_subnet returned id {subnet!r}"

    lb = elb.create_load_balancer(
        Name=name, Type="network", Scheme="internal", Subnets=[subnet],
        Tags=[{"Key": "sim2real", "Value": CHECK}])["LoadBalancers"][0]
    lb_arn = lb["LoadBalancerArn"]
    marker = "ELB " + lb_arn.split(":loadbalancer/", 1)[1]
    ctx.on_cleanup(_teardown(lambda: _unprotect_and_delete(elb, ec2, lb_arn, subnet, marker),
                             "LoadBalancerNotFound"))
    assert re.fullmatch(
        rf"arn:[^:]+:elasticloadbalancing:{re.escape(ctx.region)}:{ctx.account}:"
        rf"loadbalancer/net/{re.escape(name)}/[0-9a-f]{{16}}", lb_arn), (
        f"create_load_balancer returned ARN {lb_arn!r}")

    assert _protection(elb, lb_arn) == "false", "deletion protection is not off by default"
    elb.modify_load_balancer_attributes(LoadBalancerArn=lb_arn, Attributes=[
        {"Key": "deletion_protection.enabled", "Value": "true"}])
    assert _protection(elb, lb_arn) == "true", "deletion protection did not read back as true"

    # The balancer's interface carries its final type once provisioning completes.
    _wait_for(lambda: elb.describe_load_balancers(LoadBalancerArns=[lb_arn])["LoadBalancers"][0]
              ["State"]["Code"], lambda s: s == "active", "balancer active", budget_s=600)
    enis = _wait_for(lambda: _balancer_interfaces(ec2, subnet, marker), lambda n: len(n) == 1,
                     "one balancer interface in the subnet", budget_s=420)
    eni = enis[0]
    assert re.fullmatch(r"eni-[0-9a-f]{8,17}", eni["NetworkInterfaceId"]), (
        f"balancer interface id is {eni['NetworkInterfaceId']!r}")
    assert eni["InterfaceType"] == "network_load_balancer", (
        f"balancer interface type is {eni['InterfaceType']!r}, expected 'network_load_balancer'")
    assert eni["RequesterManaged"] is True, (
        f"balancer interface RequesterManaged is {eni['RequesterManaged']!r}, expected True")
    assert eni["VpcId"] == vpc, "the balancer interface sits outside the check's VPC"

    got = _refusal(lambda: elb.delete_load_balancer(LoadBalancerArn=lb_arn))
    assert got == ("OperationNotPermitted",
                   f"Load balancer '{lb_arn}' cannot be deleted because deletion protection is enabled"
                   ), f"deleting the protected balancer answered {got!r}"
    still = elb.describe_load_balancers(LoadBalancerArns=[lb_arn])["LoadBalancers"]
    assert [b["LoadBalancerArn"] for b in still] == [lb_arn], "the protected balancer is gone"

    got = _refusal(lambda: ec2.delete_subnet(SubnetId=subnet))
    assert got == ("DependencyViolation",
                   f"The subnet '{subnet}' has dependencies and cannot be deleted."), (
        f"deleting the subnet under the protected balancer answered {got!r}")
    kept = ec2.describe_subnets(SubnetIds=[subnet])["Subnets"]
    assert [s["SubnetId"] for s in kept] == [subnet], "the refused subnet delete removed it"
    held = _balancer_interfaces(ec2, subnet, marker)
    assert [n["NetworkInterfaceId"] for n in held] == [eni["NetworkInterfaceId"]], (
        f"the balancer interface changed after the refusals: {len(held)} interface(s)")

    _unprotect_and_delete(elb, ec2, lb_arn, subnet, marker)
    got = _refusal(lambda: elb.describe_load_balancers(LoadBalancerArns=[lb_arn]))
    assert got == ("LoadBalancerNotFound", "One or more load balancers not found"), (
        f"reading the deleted balancer answered {got!r}")

    ec2.delete_subnet(SubnetId=subnet)
    got = _refusal(lambda: ec2.describe_subnets(SubnetIds=[subnet]))
    assert got == ("InvalidSubnetID.NotFound", f"The subnet ID '{subnet}' does not exist"), (
        f"reading the deleted subnet answered {got!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
