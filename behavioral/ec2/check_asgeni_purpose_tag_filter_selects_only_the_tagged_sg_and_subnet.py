"""asgeni-purpose-tag-filter-selects-only-the-tagged-sg-and-subnet."""

from __future__ import annotations

import json
import sys
import time

from behavioral_harness import tags

CHECK = "asgeni-purpose-tag-filter-selects-only-the-tagged-sg-and-subnet"
GROUP = "filter-semantics"
SERVICES = ["ec2"]

_SG_PURPOSE = "Customer-Secondary-ENI-Security"
_SUBNET_PURPOSE = "Customer-Secondary-ENI-Attachment"


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """tag:Purpose filters pick exactly the tagged group and subnet out of look-alike siblings.

    An exact tag value matches, a sibling with the other Purpose value or none does not, and
    tag-key matches every Purpose-tagged resource.
    """
    ec2 = ctx.client("ec2")
    net = _vpc(ctx, "10.75.0.0/16")
    vpcf = {"Name": "vpc-id", "Values": [net["vpc"]]}
    sg_real = _sg(ctx, net, [{"Key": "Purpose", "Value": _SG_PURPOSE}])
    sg_other = _sg(ctx, net, [{"Key": "Purpose", "Value": _SUBNET_PURPOSE}])
    _sg(ctx, net)
    sub_real = _subnet(ctx, net, 1, [{"Key": "Purpose", "Value": _SUBNET_PURPOSE}])
    sub_other = _subnet(ctx, net, 2, [{"Key": "Purpose", "Value": _SG_PURPOSE}])
    _subnet(ctx, net, 3)

    sgs = sorted(g["GroupId"] for g in ec2.describe_security_groups(
        Filters=[vpcf, {"Name": "tag:Purpose", "Values": [_SG_PURPOSE]}])["SecurityGroups"])
    assert sgs == [sg_real], f"tag:Purpose={_SG_PURPOSE} selected groups {sgs!r}, want [{sg_real!r}]"
    subs = sorted(s["SubnetId"] for s in ec2.describe_subnets(
        Filters=[vpcf, {"Name": "tag:Purpose", "Values": [_SUBNET_PURPOSE]}])["Subnets"])
    assert subs == [sub_real], (
        f"tag:Purpose={_SUBNET_PURPOSE} selected subnets {subs!r}, want [{sub_real!r}]"
    )
    keyed = sorted(g["GroupId"] for g in ec2.describe_security_groups(
        Filters=[vpcf, {"Name": "tag-key", "Values": ["Purpose"]}])["SecurityGroups"])
    assert keyed == sorted([sg_real, sg_other]), (
        f"tag-key=Purpose selected groups {keyed!r}, expected both Purpose-tagged groups"
    )
    keyed_sub = sorted(s["SubnetId"] for s in ec2.describe_subnets(
        Filters=[vpcf, {"Name": "tag-key", "Values": ["Purpose"]}])["Subnets"])
    assert keyed_sub == sorted([sub_real, sub_other]), (
        f"tag-key=Purpose selected subnets {keyed_sub!r}, expected both Purpose-tagged subnets"
    )
    case = ec2.describe_security_groups(
        Filters=[vpcf, {"Name": "tag:Purpose", "Values": [_SG_PURPOSE.lower()]}])["SecurityGroups"]
    assert case == [], (
        f"a lower-cased tag value matched {[g['GroupId'] for g in case]!r}; tag values are "
        f"case-sensitive"
    )


def _poll(probe, predicate, *, timeout_s=120.0, interval_s=2.0, description="condition"):
    """Poll probe() until predicate(result) is truthy; return the final result (raises on timeout)."""
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if predicate(last):
            return last
        time.sleep(interval_s)
    raise AssertionError(f"{description} not met within {timeout_s}s. Last result: {last!r}")


def _error_code(fn) -> str:
    """The AWS error code fn() raises. Raises when the call SUCCEEDS: real AWS rejects it."""
    from botocore.exceptions import ClientError

    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"]
    raise AssertionError("the call succeeded; real AWS rejects it, so there is no error code")


def _code_or_ok(fn) -> str:
    """The AWS error code fn() raises, or "OK" when it succeeds -- for polling to a refusal."""
    from botocore.exceptions import ClientError

    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"]
    return "OK"


def _tags(ctx, extra=None) -> list[dict]:
    """The tags every EC2 resource here carries at create time."""
    return [{"Key": "sim2real", "Value": CHECK},
            {"Key": "Name", "Value": ctx.unique_name("sim2real-asgeni-")}] + list(extra or [])


def _spec(ctx, rtype: str, extra=None) -> list[dict]:
    return [{"ResourceType": rtype, "Tags": _tags(ctx, extra)}]


_ALREADY_GONE = {"NoSuchEntity", "InvalidGroup.NotFound", "InvalidSubnetID.NotFound",
                 "InvalidVpcID.NotFound", "InvalidNetworkInterfaceID.NotFound",
                 "InvalidLaunchTemplateName.NotFoundException", "InvalidLaunchTemplateId.NotFound"}


def _quiet(fn) -> None:
    """Run one teardown step; report, never raise, so the next step still runs.

    A resource the check already deleted on its happy path answers not-found here; that is not a
    leak and is not reported as one.
    """
    from botocore.exceptions import ClientError

    try:
        fn()
    except ClientError as exc:
        if exc.response["Error"]["Code"] not in _ALREADY_GONE:
            raise RuntimeError(f"teardown step failed: {exc}") from exc
    except Exception as exc:  # noqa: BLE001 - a teardown must not mask the verdict
        raise RuntimeError(f"teardown step failed: {type(exc).__name__}: {exc}") from exc


def _vpc(ctx, cidr: str = "10.77.0.0/16") -> dict:
    """A tagged VPC whose delete is registered before anything placed in it."""
    ec2 = ctx.client("ec2")
    vpc = ec2.create_vpc(CidrBlock=cidr, TagSpecifications=_spec(ctx, "vpc"))["Vpc"]["VpcId"]
    ctx.on_cleanup(lambda: _quiet(lambda: ec2.delete_vpc(VpcId=vpc)))
    az = ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]},
                 {"Name": "zone-type", "Values": ["availability-zone"]}],
    )["AvailabilityZones"][0]["ZoneName"]
    return {"vpc": vpc, "az": az, "cidr": cidr}


def _subnet(ctx, net: dict, index: int, extra_tags=None) -> str:
    ec2 = ctx.client("ec2")
    base = net["cidr"].split(".")
    cidr = f"{base[0]}.{base[1]}.{index}.0/24"
    sub = ec2.create_subnet(VpcId=net["vpc"], CidrBlock=cidr, AvailabilityZone=net["az"],
                            TagSpecifications=_spec(ctx, "subnet", extra_tags))["Subnet"]["SubnetId"]
    ctx.on_cleanup(lambda: _quiet(lambda: ec2.delete_subnet(SubnetId=sub)))
    return sub


def _sg(ctx, net: dict, extra_tags=None) -> str:
    ec2 = ctx.client("ec2")
    sg = ec2.create_security_group(
        GroupName=ctx.unique_name("sim2real-asgeni-"), Description="sim2real asgeni probe",
        VpcId=net["vpc"], TagSpecifications=_spec(ctx, "security-group", extra_tags))["GroupId"]
    ctx.on_cleanup(lambda: _quiet(lambda: ec2.delete_security_group(GroupId=sg)))
    return sg


def _deleted_sg(ctx, net: dict) -> str:
    """A well-formed security-group id that EXISTED in this region and no longer does.

    Minted rather than typed: EC2 ids carry internal structure, so a hand-typed hex string can be
    refused as Malformed instead of NotFound -- a different claim.
    """
    ec2 = ctx.client("ec2")
    sg = ec2.create_security_group(
        GroupName=ctx.unique_name("sim2real-asgeni-gone-"), Description="sim2real asgeni gone",
        VpcId=net["vpc"], TagSpecifications=_spec(ctx, "security-group"))["GroupId"]
    ec2.delete_security_group(GroupId=sg)
    _poll(lambda: _code_or_ok(lambda: ec2.describe_security_groups(GroupIds=[sg])),
          lambda c: c != "OK", timeout_s=60.0, description=f"deleted group {sg} stops describing")
    return sg


def _deleted_subnet(ctx, net: dict, index: int) -> str:
    """A well-formed subnet id that EXISTED in this VPC and no longer does."""
    ec2 = ctx.client("ec2")
    base = net["cidr"].split(".")
    sub = ec2.create_subnet(VpcId=net["vpc"], CidrBlock=f"{base[0]}.{base[1]}.{index}.0/24",
                            TagSpecifications=_spec(ctx, "subnet"))["Subnet"]["SubnetId"]
    ec2.delete_subnet(SubnetId=sub)
    _poll(lambda: _code_or_ok(lambda: ec2.describe_subnets(SubnetIds=[sub])),
          lambda c: c != "OK", timeout_s=60.0, description=f"deleted subnet {sub} stops describing")
    return sub


def _vpc_enis(ctx, vpc: str) -> list[str]:
    resp = ctx.client("ec2").describe_network_interfaces(
        Filters=[{"Name": "vpc-id", "Values": [vpc]}])
    return sorted(e["NetworkInterfaceId"] for e in resp["NetworkInterfaces"])


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
