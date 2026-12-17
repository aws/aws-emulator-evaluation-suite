"""delete-standard-firewall-with-nat-gateway-deletion-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "delete-standard-firewall-with-nat-gateway-deletion-rejected"
GROUP = "firewall-deletion"
SERVICES = ["ec2", "network-firewall"]

_LABEL = [{"Key": "sim2real", "Value": CHECK}]


def _undo(fn, *gone: str):
    """Cleanup calling ``fn``; only the resource's own not-found ``gone`` codes are swallowed."""

    def call() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise

    return call


def _until(read, done, what: str, budget_s: float):
    """Re-read every 2 s until ``done(value)``; fail quoting the last value after ``budget_s``."""
    stop = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > stop:
            raise AssertionError(f"{what} not reached in {budget_s:.0f}s; last read {value!r}")
        time.sleep(2)


def _status(nfw, name: str) -> str:
    try:
        return nfw.describe_firewall(FirewallName=name)["FirewallStatus"]["Status"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return "ABSENT"
        raise


def _delete_firewall_and_wait(nfw, name: str) -> None:
    """Delete the firewall and wait until it is gone, so its subnet and policy can follow."""
    try:
        nfw.delete_firewall(FirewallName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    _until(lambda: _status(nfw, name), lambda s: s == "ABSENT", "firewall deletion", 1200)


def _delete_policy(nfw, policy: str) -> None:
    """Delete the policy, waiting with backoff while a just-deleted firewall still holds it."""
    for attempt in range(10):
        try:
            nfw.delete_firewall_policy(FirewallPolicyName=policy)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "ResourceNotFoundException":
                return
            if code != "InvalidOperationException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 30))


def _endpoints(ec2, vpc: str) -> list[str]:
    """States of the live VPC endpoints in ``vpc``: the firewall's endpoint is one of them."""
    rows = ec2.describe_vpc_endpoints(Filters=[{"Name": "vpc-id", "Values": [vpc]}])["VpcEndpoints"]
    return sorted(r["State"].lower() for r in rows if r["State"].lower() not in ("deleted",))


def _refusal(call) -> tuple[str, str]:
    """``(code, message)`` of the refusal; a success fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected DeleteFirewall to be refused, but it answered {answer!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """DeleteFirewall asking to delete associated NAT gateways is refused for a standard firewall,
    which keeps running with its endpoint in the VPC; a plain delete then removes both.
    """
    ec2 = ctx.client("ec2")
    nfw = ctx.client("network-firewall")

    vpc = ec2.create_vpc(CidrBlock="10.91.0.0/16", TagSpecifications=[
        {"ResourceType": "vpc", "Tags": _LABEL}])["Vpc"]["VpcId"]
    ctx.on_cleanup(_undo(lambda: ec2.delete_vpc(VpcId=vpc), "InvalidVpcID.NotFound"))
    zone = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]}])["AvailabilityZones"])
    assert zone, "the region reports no available Availability Zone"
    subnet = ec2.create_subnet(VpcId=vpc, CidrBlock="10.91.1.0/28", AvailabilityZone=zone[0],
                               TagSpecifications=[{"ResourceType": "subnet", "Tags": _LABEL}],
                               )["Subnet"]["SubnetId"]
    ctx.on_cleanup(_undo(lambda: ec2.delete_subnet(SubnetId=subnet), "InvalidSubnetID.NotFound"))

    policy = ctx.unique_name("sim2real-xsvc-nfwpol-")
    nfw.create_firewall_policy(FirewallPolicyName=policy, Tags=_LABEL, FirewallPolicy={
        "StatelessDefaultActions": ["aws:forward_to_sfe"],
        "StatelessFragmentDefaultActions": ["aws:forward_to_sfe"],
    })
    ctx.on_cleanup(lambda: _delete_policy(nfw, policy))
    policy_arn = nfw.describe_firewall_policy(
        FirewallPolicyName=policy)["FirewallPolicyResponse"]["FirewallPolicyArn"]

    name = ctx.unique_name("sim2real-xsvc-nfw-")
    nfw.create_firewall(FirewallName=name, FirewallPolicyArn=policy_arn, VpcId=vpc,
                        SubnetMappings=[{"SubnetId": subnet}], DeleteProtection=False, Tags=_LABEL)
    ctx.on_cleanup(lambda: _delete_firewall_and_wait(nfw, name))
    _until(lambda: _status(nfw, name), lambda s: s == "READY", "firewall READY", 1200)
    _until(lambda: _endpoints(ec2, vpc), lambda e: e == ["available"],
           "the firewall endpoint available in the VPC", 300)

    code, message = _refusal(
        lambda: nfw.delete_firewall(FirewallName=name, DeleteAssociatedNatGateways=True))
    assert code == "InvalidRequestException", (
        f"DeleteFirewall with DeleteAssociatedNatGateways was refused {code!r}, "
        "expected 'InvalidRequestException'"
    )
    stable = ("firewall ARN cannot cascade-delete NAT Gateways on a firewall that preserves source "
              "IP addresses. This option is only supported on a firewall created with "
              "NoSourcePreservation, parameter: [arn:")
    named = f":firewall/{name}]"
    assert message.startswith(stable) and message.endswith(named), (
        f"the refusal reads {message!r}, expected {stable!r} ... {named!r}"
    )
    assert _status(nfw, name) == "READY", (
        f"the refused delete moved the firewall to {_status(nfw, name)!r}, expected it still READY"
    )
    assert _endpoints(ec2, vpc) == ["available"], (
        f"the refused delete changed the VPC's endpoints to {_endpoints(ec2, vpc)!r}"
    )

    gone = nfw.delete_firewall(FirewallName=name)
    assert gone["Firewall"]["FirewallName"] == name, (
        f"the plain delete answered for firewall {gone['Firewall'].get('FirewallName')!r}"
    )
    _until(lambda: _status(nfw, name), lambda s: s == "ABSENT", "firewall deletion", 1200)
    _until(lambda: _endpoints(ec2, vpc), lambda e: e == [],
           "the firewall endpoint removed from the VPC", 300)
    again = _refusal(lambda: nfw.delete_firewall(FirewallName=name))
    missing = ("ResourceNotFoundException",
               "No object with the provided name or resource identifier was found")
    assert again == missing, f"deleting the deleted firewall again answered {again!r}, expected {missing!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
