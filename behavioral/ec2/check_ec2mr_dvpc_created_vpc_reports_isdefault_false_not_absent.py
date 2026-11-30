"""ec2mr-dvpc-created-vpc-reports-isdefault-false-not-absent."""

from __future__ import annotations

import sys
import time

from behavioral_harness import tags

CHECK = "ec2mr-dvpc-created-vpc-reports-isdefault-false-not-absent"
GROUP = "default-vpc-membership"
SERVICES = ["ec2"]


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A caller-created VPC reports `IsDefault` present and False in CreateVpc and DescribeVpcs.

    It also joins the isDefault=false filter result and never the isDefault=true one.
    """
    ec2 = ctx.client("ec2")
    name = ctx.unique_name("sim2real-ec2mr-")

    created = ec2.create_vpc(CidrBlock="10.188.0.0/16",
                             TagSpecifications=_tags("vpc", name))["Vpc"]
    vpc = created["VpcId"]
    ctx.on_cleanup(lambda: _drop_vpc(ctx, vpc))

    # CreateVpc takes no IsDefault parameter; the flag is entirely service-assigned.
    assert "IsDefault" in created, (
        f"CreateVpc's response for {vpc!r} omits IsDefault entirely: {sorted(created)!r} — the key the "
        f"caller cannot set is the one the derivation reads"
    )
    assert created["IsDefault"] is False, (
        f"CreateVpc reported IsDefault={created['IsDefault']!r} for a caller-created VPC, expected "
        f"exactly False"
    )

    _poll_until(lambda: ec2.describe_vpcs(VpcIds=[vpc])["Vpcs"][0]["State"],
                lambda s: s == "available", description=f"vpc {vpc} available")
    described = ec2.describe_vpcs(VpcIds=[vpc])["Vpcs"][0]
    assert "IsDefault" in described, (
        f"DescribeVpcs omits IsDefault for {vpc!r}: {sorted(described)!r}"
    )
    assert described["IsDefault"] is False, (
        f"DescribeVpcs reports IsDefault={described['IsDefault']!r} for {vpc!r}, expected False — an "
        f"omission here is not the same as False, and a derivation using .get() would treat the two "
        f"alike while a strict one raises"
    )

    # It joins the false branch and never the true one; both reads are scoped to this VPC by id, so
    # the account's own networks cannot move the answer.
    for value, want in (("false", [vpc]), ("true", [])):
        got = [v["VpcId"] for v in ec2.describe_vpcs(
            Filters=[{"Name": "vpc-id", "Values": [vpc]},
                     {"Name": "isDefault", "Values": [value]}])["Vpcs"]]
        assert got == want, (
            f"isDefault={value} scoped to the caller-created VPC {vpc!r} returned {got!r}, "
            f"expected {want!r}"
        )


def _poll_until(probe, predicate, *, timeout_s=120.0, interval_s=2.0, description="condition"):
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if predicate(last):
            return last
        time.sleep(interval_s)
    raise AssertionError(f"{description} not met within {timeout_s}s. Last result: {last!r}")


def _tags(kind: str, name: str) -> list[dict]:
    return [{"ResourceType": kind,
             "Tags": [{"Key": "Name", "Value": name}, {"Key": "sim2real", "Value": "ec2-multiregion"}]}]


def _drop_vpc(ctx, vpc: str) -> None:
    try:
        ctx.client("ec2").delete_vpc(VpcId=vpc)
    except Exception as exc:  # noqa: BLE001 - a teardown must not mask the verdict
        if "NotFound" not in str(exc):
            raise RuntimeError(f"vpc {vpc} not deleted: {exc}") from exc


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
