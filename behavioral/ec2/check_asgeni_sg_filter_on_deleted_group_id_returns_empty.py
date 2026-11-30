"""asgeni-sg-filter-on-deleted-group-id-returns-empty."""

from __future__ import annotations

import time

from behavioral_harness import tags

CHECK = "asgeni-sg-filter-on-deleted-group-id-returns-empty"
GROUP = "filter-semantics"
SERVICES = ["ec2"]


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A group-id FILTER naming a deleted group answers an empty list, never an error.

    A filter listing a live id alongside the dead one narrows to exactly the live group, and a
    vpc-id-scoped listing never resurrects the dead id either.
    """
    ec2 = ctx.client("ec2")
    net = _vpc(ctx, "10.71.0.0/16")
    live = _sg(ctx, net)
    gone = _deleted_sg(ctx, net)

    only_gone = ec2.describe_security_groups(
        Filters=[{"Name": "group-id", "Values": [gone]}])["SecurityGroups"]
    assert only_gone == [], (
        f"a group-id filter naming the deleted group {gone!r} returned {only_gone!r}, expected []"
    )
    mixed = _poll(
        lambda: sorted(g["GroupId"] for g in ec2.describe_security_groups(
            Filters=[{"Name": "group-id", "Values": [live, gone]}])["SecurityGroups"]),
        lambda ids: ids == [live], timeout_s=60.0,
        description=f"filter on [{live}, {gone}] narrows to the live group")
    assert mixed == [live], (
        f"a group-id filter naming live {live!r} and deleted {gone!r} returned {mixed!r}, "
        f"expected exactly the live group"
    )
    scoped = sorted(g["GroupId"] for g in ec2.describe_security_groups(
        Filters=[{"Name": "vpc-id", "Values": [net["vpc"]]}])["SecurityGroups"])
    assert gone not in scoped and live in scoped and len(scoped) == 2, (
        f"the VPC {net['vpc']!r} lists groups {scoped!r}; expected its default group and {live!r} "
        f"only, never the deleted {gone!r}"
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


def _teardown(undo, *not_found: str):
    """A cleanup step where a failed delete raises; only the resource's own not-found codes mean it is already gone."""
    from botocore.exceptions import ClientError

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _vpc(ctx, cidr: str = "10.77.0.0/16") -> dict:
    """A tagged VPC whose delete is registered before anything placed in it."""
    ec2 = ctx.client("ec2")
    vpc = ec2.create_vpc(CidrBlock=cidr, TagSpecifications=_spec(ctx, "vpc"))["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_vpc(VpcId=vpc), "InvalidVpcID.NotFound"))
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
    ctx.on_cleanup(_teardown(lambda: ec2.delete_subnet(SubnetId=sub), "InvalidSubnetID.NotFound"))
    return sub


def _sg(ctx, net: dict, extra_tags=None) -> str:
    ec2 = ctx.client("ec2")
    sg = ec2.create_security_group(
        GroupName=ctx.unique_name("sim2real-asgeni-"), Description="sim2real asgeni probe",
        VpcId=net["vpc"], TagSpecifications=_spec(ctx, "security-group", extra_tags))["GroupId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_security_group(GroupId=sg), "InvalidGroup.NotFound"))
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
