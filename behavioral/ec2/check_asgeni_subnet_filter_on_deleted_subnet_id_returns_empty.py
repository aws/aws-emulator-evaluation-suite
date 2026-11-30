"""asgeni-subnet-filter-on-deleted-subnet-id-returns-empty."""

from __future__ import annotations

import time

from behavioral_harness import tags

CHECK = "asgeni-subnet-filter-on-deleted-subnet-id-returns-empty"
GROUP = "filter-semantics"
SERVICES = ["ec2"]


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A subnet-id FILTER naming a deleted subnet answers [], and narrows a mixed list to just the
    live one -- unlike SubnetIds, which refuses the unknown id outright.
    """
    ec2 = ctx.client("ec2")
    net = _vpc(ctx, "10.73.0.0/16")
    live = _subnet(ctx, net, 1)
    gone = _deleted_subnet(ctx, net, 2)

    only_gone = ec2.describe_subnets(Filters=[{"Name": "subnet-id", "Values": [gone]}])["Subnets"]
    assert only_gone == [], (
        f"a subnet-id filter naming the deleted subnet {gone!r} returned {only_gone!r}, expected []"
    )
    mixed = _poll(
        lambda: sorted(s["SubnetId"] for s in ec2.describe_subnets(
            Filters=[{"Name": "subnet-id", "Values": [live, gone]}])["Subnets"]),
        lambda ids: ids == [live], timeout_s=60.0,
        description=f"filter on [{live}, {gone}] narrows to the live subnet")
    assert mixed == [live], (
        f"a subnet-id filter naming live {live!r} and deleted {gone!r} returned {mixed!r}"
    )
    in_vpc = sorted(s["SubnetId"] for s in ec2.describe_subnets(
        Filters=[{"Name": "vpc-id", "Values": [net["vpc"]]}])["Subnets"])
    assert in_vpc == [live], (
        f"VPC {net['vpc']!r} lists subnets {in_vpc!r}, expected only {live!r}"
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
    """A cleanup running ``undo()`` where a failed delete raises.

    Only the resource's own ``not_found`` codes mean it is already gone.
    """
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


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
