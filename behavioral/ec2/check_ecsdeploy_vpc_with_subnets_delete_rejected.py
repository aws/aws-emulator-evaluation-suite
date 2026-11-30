"""ecsdeploy-vpc-with-subnets-delete-rejected."""

from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "ecsdeploy-vpc-with-subnets-delete-rejected"
GROUP = "negative-boundary"
SERVICES = ["ec2"]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """DeleteVpc refuses while any subnet remains and succeeds only once every subnet is gone.

    Two subnets probe the SET, not the trigger: deleting the first must still refuse, and only
    deleting the last un-gates the VPC.
    """
    ec2 = ctx.client("ec2")
    vpc = _vpc(ctx, ec2, "10.111.0.0/16")
    azs = _azs(ec2, 2)
    subnets = [_subnet(ctx, ec2, vpc, f"10.111.{16 * i}.0/20", az) for i, az in enumerate(azs)]
    expected_blocked = f"The vpc '{vpc}' has dependencies and cannot be deleted."

    code, message = _error(lambda: ec2.delete_vpc(VpcId=vpc))
    assert code == "DependencyViolation", f"a VPC with two subnets must refuse deletion; got {code!r}"
    assert message == expected_blocked, f"unexpected DependencyViolation message; got {message!r}"
    still = ec2.describe_vpcs(VpcIds=[vpc])["Vpcs"]
    assert [v["VpcId"] for v in still] == [vpc], f"the refused delete must keep the VPC; got {still!r}"

    ec2.delete_subnet(SubnetId=subnets[0])
    code, message = _error(lambda: ec2.delete_vpc(VpcId=vpc))
    assert code == "DependencyViolation", (
        f"one of two subnets remains; delete must still refuse; got {code!r}"
    )
    assert message == expected_blocked, (
        f"unexpected DependencyViolation message with one subnet left; got {message!r}"
    )
    still = ec2.describe_vpcs(VpcIds=[vpc])["Vpcs"]
    assert [v["VpcId"] for v in still] == [vpc], f"the refused delete must keep the VPC; got {still!r}"

    ec2.delete_subnet(SubnetId=subnets[1])
    ec2.delete_vpc(VpcId=vpc)
    code, message = _absent_error(lambda: ec2.describe_vpcs(VpcIds=[vpc]))
    assert code == "InvalidVpcID.NotFound", f"the emptied VPC must delete; describe returned {code!r}"
    expected_gone = f"The vpc ID '{vpc}' does not exist"
    assert message == expected_gone, f"unexpected InvalidVpcID.NotFound message; got {message!r}"

    dead_code, _ = _absent_error(lambda: ec2.delete_vpc(VpcId=vpc))
    assert dead_code == "InvalidVpcID.NotFound", (
        f"a second DeleteVpc on the dead id must still answer NotFound; got {dead_code!r}"
    )


def _error(fn) -> tuple[str, str]:
    """The (code, message) fn() raises. RAISES when the call succeeds: real AWS rejects it."""
    try:
        fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message", "")
    raise AssertionError("the call SUCCEEDED; real AWS rejects it, so there is no error code")


def _absent_error(fn) -> tuple[str, str]:
    """The (code, message) fn() raises; a success fails the check — for asserting an ABSENCE."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message", "")
    raise AssertionError(f"expected a rejection, but it succeeded: {result!r}")


def _teardown(fn, what: str, *, retry_codes: tuple[str, ...] = (), gone_codes: tuple[str, ...] = (),
              timeout_s: float = 600.0) -> None:
    """Run one delete in an on_cleanup slot: retry a named transient refusal (a dependency still
    draining) within a bounded deadline, treat a not-found as done, and raise otherwise."""
    deadline = time.monotonic() + timeout_s
    while True:
        try:
            fn()
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code in gone_codes or "NotFound" in code:
                return
            if code in retry_codes and time.monotonic() < deadline:
                time.sleep(10)
                continue
            raise RuntimeError(f"{what}: {code}: {exc}") from exc


def _tagspec(resource_type: str, name: str) -> list[dict]:
    """Tag at CREATE: an id-only EC2 resource is reachable for cleanup by tag only."""
    return [{"ResourceType": resource_type,
             "Tags": [{"Key": "sim2real", "Value": "ecsdeploy"}, {"Key": "Name", "Value": name}]}]


def _vpc(ctx, ec2, cidr: str) -> str:
    """A tagged VPC of our own, deleted last (every child registers its cleanup after this one)."""
    name = ctx.unique_name("sim2real-ecsdeploy-vpc-")
    vpc = ec2.create_vpc(CidrBlock=cidr, TagSpecifications=_tagspec("vpc", name))["Vpc"]["VpcId"]
    ctx.on_cleanup(lambda: _teardown(lambda: ec2.delete_vpc(VpcId=vpc), f"vpc {vpc}",
                                      retry_codes=("DependencyViolation",)))
    return vpc


def _subnet(ctx, ec2, vpc: str, cidr: str, az: str) -> str:
    name = ctx.unique_name("sim2real-ecsdeploy-sn-")
    subnet = ec2.create_subnet(VpcId=vpc, CidrBlock=cidr, AvailabilityZone=az,
                                TagSpecifications=_tagspec("subnet", name))["Subnet"]["SubnetId"]
    ctx.on_cleanup(lambda: _teardown(lambda: ec2.delete_subnet(SubnetId=subnet), f"subnet {subnet}",
                                      retry_codes=("DependencyViolation",)))
    return subnet


def _azs(ec2, n: int) -> list[str]:
    zones = sorted(z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]},
                 {"Name": "zone-type", "Values": ["availability-zone"]}])["AvailabilityZones"])
    assert len(zones) >= n, f"the region must offer {n} availability zones; got {zones!r}"
    return zones[:n]


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
