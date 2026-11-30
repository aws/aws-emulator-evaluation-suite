"""vvd-vpc-delete-with-subnets-rejected."""

from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "vvd-vpc-delete-with-subnets-rejected"
GROUP = "vpc-substrate"
SERVICES = ["ec2"]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """DeleteVpc is refused with DependencyViolation while any subnet remains — including with
    just one of two left after a partial teardown — and succeeds only once the last one is gone."""
    ec2 = ctx.client("ec2")
    tag = ctx.unique_name("sim2real-vvd-dep-")
    vpc = _vpc(ctx, ec2, tag)
    zones = _azs(ec2, 2)
    subs = [_subnet(ctx, ec2, vpc, f"10.0.{i}.0/24", az, tag)["SubnetId"]
            for i, az in enumerate(zones, start=1)]

    err = _error(lambda: ec2.delete_vpc(VpcId=vpc))
    assert err == ("DependencyViolation", f"The vpc '{vpc}' has dependencies and cannot be deleted."), (
        f"deleting a VPC with two subnets raised {err!r}"
    )
    still = ec2.describe_vpcs(VpcIds=[vpc])["Vpcs"]
    assert [v["State"] for v in still] == ["available"], f"after the refusal the VPC reads {still!r}"

    # Partial teardown: one of the two subnets gone is not enough. The restore's per-resource
    # order only works because AWS gates on ANY remaining dependency, not on a whole batch.
    ec2.delete_subnet(SubnetId=subs[0])
    err = _error(lambda: ec2.delete_vpc(VpcId=vpc))
    assert err == ("DependencyViolation", f"The vpc '{vpc}' has dependencies and cannot be deleted."), (
        f"with one of two subnets deleted, DeleteVpc raised {err!r}"
    )

    # Positive control: once the last subnet is gone, the identical call succeeds.
    ec2.delete_subnet(SubnetId=subs[1])
    ec2.delete_vpc(VpcId=vpc)
    gone = _poll(lambda: ec2.describe_vpcs(Filters=[{"Name": "vpc-id", "Values": [vpc]}])["Vpcs"],
                 lambda vs: vs == [], timeout_s=60.0, description=f"{vpc} no longer listed")
    assert gone == [], f"the VPC still lists after an in-order delete: {gone!r}"


def _error(fn):
    """Call fn() and return its ClientError (code, message); an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message")
    raise AssertionError(f"expected a rejection, but the call succeeded and returned {result!r}")


def _poll(probe, predicate, *, timeout_s=120.0, interval_s=3.0, description="condition"):
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if predicate(last):
            return last
        time.sleep(interval_s)
    raise AssertionError(f"{description} not met within {timeout_s}s. Last result: {last!r}")


def _azs(ec2, n: int = 2) -> list[str]:
    """The first n AVAILABLE zones in API order, which is how the reference trajectory picks them."""
    zones = [z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]}])["AvailabilityZones"]]
    assert len(zones) >= n, (
        f"region {ec2.meta.region_name!r} has {len(zones)} available zones; this check needs {n}"
    )
    return zones[:n]


def _teardown(undo, *not_found: str):
    """A cleanup running undo() where a failed delete raises; only the resource's own not-found
    code means it is already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _vpc(ctx, ec2, tag: str, cidr: str = "10.0.0.0/16") -> str:
    vpc = ec2.create_vpc(CidrBlock=cidr, TagSpecifications=[
        {"ResourceType": "vpc", "Tags": [{"Key": "Name", "Value": tag}]}])["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_vpc(VpcId=vpc), "InvalidVpcID.NotFound"))
    return vpc


def _subnet(ctx, ec2, vpc: str, cidr: str, az: str, tag: str) -> dict:
    sub = ec2.create_subnet(VpcId=vpc, CidrBlock=cidr, AvailabilityZone=az, TagSpecifications=[
        {"ResourceType": "subnet", "Tags": [{"Key": "Name", "Value": tag}]}])["Subnet"]
    sid = sub["SubnetId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_subnet(SubnetId=sid), "InvalidSubnetID.NotFound"))
    return sub


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
