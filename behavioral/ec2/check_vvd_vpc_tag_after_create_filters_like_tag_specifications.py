"""vvd-vpc-tag-after-create-filters-like-tag-specifications."""

from __future__ import annotations

import sys
import time

from behavioral_harness import tags

CHECK = "vvd-vpc-tag-after-create-filters-like-tag-specifications"
GROUP = "vpc-substrate"
SERVICES = ["ec2"]


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A Name tag added by CreateTags after CreateVpc is as visible as one set at create time.

    Both VPCs answer the same `tag:Name` filter, carry exactly one Name tag, and DescribeTags
    reports both as resource-type `vpc`.
    """
    ec2 = ctx.client("ec2")
    tag = ctx.unique_name("sim2real-vvd-tag-")
    at_create = _vpc(ctx, ec2, tag, "10.0.0.0/16")
    after = ec2.create_vpc(CidrBlock="10.1.0.0/16")["Vpc"]["VpcId"]
    ctx.on_cleanup(lambda: _retry_delete(lambda: ec2.delete_vpc(VpcId=after), f"vpc {after}"))
    ec2.create_tags(Resources=[after], Tags=[{"Key": "Name", "Value": tag}])

    found = _poll(
        lambda: sorted(v["VpcId"] for v in ec2.describe_vpcs(
            Filters=[{"Name": "tag:Name", "Values": [tag]}])["Vpcs"]),
        lambda ids: len(ids) == 2, timeout_s=60.0, description="both VPCs answer the tag filter")
    assert found == sorted([at_create, after]), f"the tag filter found {found!r}"
    for vpc in (at_create, after):
        names = [t["Value"] for t in ec2.describe_vpcs(VpcIds=[vpc])["Vpcs"][0].get("Tags", [])
                 if t["Key"] == "Name"]
        assert names == [tag], f"{vpc} carries Name tags {names!r}"
    described = sorted((t["ResourceId"], t["ResourceType"]) for t in ec2.describe_tags(
        Filters=[{"Name": "key", "Values": ["Name"]}, {"Name": "value", "Values": [tag]}])["Tags"])
    assert described == sorted([(at_create, "vpc"), (after, "vpc")]), (
        f"DescribeTags reports {described!r}"
    )


def _poll(probe, predicate, *, timeout_s=120.0, interval_s=3.0, description="condition"):
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if predicate(last):
            return last
        time.sleep(interval_s)
    raise AssertionError(f"{description} not met within {timeout_s}s. Last result: {last!r}")


def _retry_delete(call, what: str) -> None:
    """One teardown call, retried while a dependency drains; a final failure raises."""
    last = None
    for _ in range(40):
        try:
            call()
            return
        except Exception as exc:  # noqa: BLE001 - a teardown must not mask the verdict
            last = exc
            text = str(exc)
            if "NotFound" in text or "does not exist" in text:
                return
            if "DependencyViolation" not in text and "InUse" not in text:
                break
            time.sleep(5)
    raise RuntimeError(f"could not delete {what}: {last}")


def _vpc(ctx, ec2, tag: str, cidr: str = "10.0.0.0/16") -> str:
    vpc = ec2.create_vpc(CidrBlock=cidr, TagSpecifications=[
        {"ResourceType": "vpc", "Tags": [{"Key": "Name", "Value": tag}]}])["Vpc"]["VpcId"]
    ctx.on_cleanup(lambda: _retry_delete(lambda: ec2.delete_vpc(VpcId=vpc), f"vpc {vpc}"))
    return vpc


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
