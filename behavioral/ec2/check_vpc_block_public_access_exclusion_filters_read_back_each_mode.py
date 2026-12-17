"""vpc-block-public-access-exclusion-filters-read-back-each-mode."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "vpc-block-public-access-exclusion-filters-read-back-each-mode"
GROUP = "relation"
SERVICES = ["ec2"]

_GONE = "InvalidVpcBlockPublicAccessExclusionId.NotFound"


def _as_ec2_id(value, prefix: str, what: str) -> str:
    """Return value if it is prefix then 17 lowercase hex digits, the form EC2 gives its ids."""
    if isinstance(value, str) and re.fullmatch(re.escape(prefix) + "[0-9a-f]{17}", value):
        return value
    head, _, tail = value.rpartition("-") if isinstance(value, str) else ("", "", "")
    raise AssertionError(f"{what} lacks the {prefix}<17 hex> form: prefix {head!r}, suffix of {len(tail)} characters")


def _tags(ctx, kind: str, label: str, run_tag: str) -> list:
    return [{
        "ResourceType": kind,
        "Tags": [
            {"Key": "Name", "Value": ctx.unique_name(f"sim2real-{label}-")},
            {"Key": "sim2real", "Value": CHECK},
            {"Key": "sim2real-run", "Value": run_tag},
        ],
    }]


def _wait_for(read, done, what: str, budget_s: float):
    deadline = time.monotonic() + budget_s
    seen = None
    while True:
        seen = read()
        if done(seen):
            return seen
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached within {budget_s:.0f}s; last read {seen!r}")
        time.sleep(2)


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _select(ec2, filters: list) -> dict:
    found = {}
    token = None
    for _ in range(20):
        kwargs = {"Filters": filters, "MaxResults": 100}
        if token:
            kwargs["NextToken"] = token
        resp = ec2.describe_vpc_block_public_access_exclusions(**kwargs)
        for e in resp["VpcBlockPublicAccessExclusions"]:
            found[e["ExclusionId"]] = e
        token = resp.get("NextToken")
        if not token:
            return found
    raise AssertionError("DescribeVpcBlockPublicAccessExclusions did not stop paging")


def _state(ec2, exclusion: str) -> str:
    try:
        got = ec2.describe_vpc_block_public_access_exclusions(ExclusionIds=[exclusion])[
            "VpcBlockPublicAccessExclusions"
        ]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == _GONE:
            return "absent"
        raise
    return got[0]["State"] if got else "absent"


@tags("axis:happy-path", "cap:c4", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A VPC excluded with allow-egress and a subnet excluded with allow-bidirectional read back with
    the mode, resource ARN and tags each was given, and each mode and ARN filter selects only its own.
    """
    ec2 = ctx.client("ec2")
    left = ctx.time_left()
    left = 1500.0 if left is None else left
    budget = max(60.0, min(600.0, left / 3))
    run_tag = ctx.unique_name("bpa-")

    egress_vpc = _as_ec2_id(ec2.create_vpc(
        CidrBlock="10.91.0.0/16", TagSpecifications=_tags(ctx, "vpc", "bpa-egress-vpc", run_tag)
    )["Vpc"]["VpcId"], "vpc-", "the allow-egress VpcId")
    ctx.on_cleanup(_teardown(lambda v=egress_vpc: ec2.delete_vpc(VpcId=v), "InvalidVpcID.NotFound"))
    other_vpc = _as_ec2_id(ec2.create_vpc(
        CidrBlock="10.92.0.0/16", TagSpecifications=_tags(ctx, "vpc", "bpa-other-vpc", run_tag)
    )["Vpc"]["VpcId"], "vpc-", "the subnet's VpcId")
    ctx.on_cleanup(_teardown(lambda v=other_vpc: ec2.delete_vpc(VpcId=v), "InvalidVpcID.NotFound"))
    subnet = _as_ec2_id(ec2.create_subnet(
        VpcId=other_vpc, CidrBlock="10.92.4.0/24",
        TagSpecifications=_tags(ctx, "subnet", "bpa-subnet", run_tag),
    )["Subnet"]["SubnetId"], "subnet-", "the SubnetId")
    ctx.on_cleanup(_teardown(lambda s=subnet: ec2.delete_subnet(SubnetId=s), "InvalidSubnetID.NotFound"))

    created: list[str] = []

    def _delete_exclusions():
        for exclusion in created:
            _teardown(lambda e=exclusion: ec2.delete_vpc_block_public_access_exclusion(ExclusionId=e), _GONE)()
        for exclusion in created:
            _wait_for(lambda e=exclusion: _state(ec2, e), lambda s: s in ("delete-complete", "absent"),
                      "exclusion deleted", 700.0)

    ctx.on_cleanup(_delete_exclusions)

    egress = ec2.create_vpc_block_public_access_exclusion(
        VpcId=egress_vpc, InternetGatewayExclusionMode="allow-egress",
        TagSpecifications=_tags(ctx, "vpc-block-public-access-exclusion", "bpa-egress", run_tag),
    )["VpcBlockPublicAccessExclusion"]["ExclusionId"]
    created.append(egress)
    _as_ec2_id(egress, "vpcbpa-exclude-", "the allow-egress ExclusionId")
    both = ec2.create_vpc_block_public_access_exclusion(
        SubnetId=subnet, InternetGatewayExclusionMode="allow-bidirectional",
        TagSpecifications=_tags(ctx, "vpc-block-public-access-exclusion", "bpa-both", run_tag),
    )["VpcBlockPublicAccessExclusion"]["ExclusionId"]
    created.append(both)
    _as_ec2_id(both, "vpcbpa-exclude-", "the allow-bidirectional ExclusionId")

    mine = [{"Name": "tag:sim2real-run", "Values": [run_tag]}]
    settled = _wait_for(
        lambda: _select(ec2, mine),
        lambda got: set(got) == {egress, both}
        and all(e["State"] in ("create-complete", "create-failed") for e in got.values()),
        "both exclusions settled", budget,
    )
    vpc_arn = f"arn:aws:ec2:{ctx.region}:{ctx.account}:vpc/{egress_vpc}"
    subnet_arn = f"arn:aws:ec2:{ctx.region}:{ctx.account}:subnet/{subnet}"
    expected = {egress: ("allow-egress", vpc_arn), both: ("allow-bidirectional", subnet_arn)}
    for exclusion, (mode, arn) in expected.items():
        e = settled[exclusion]
        assert e["State"] == "create-complete", f"an exclusion ended {e['State']!r}"
        assert e["InternetGatewayExclusionMode"] == mode, (
            f"exclusion read back mode {e['InternetGatewayExclusionMode']!r}, expected {mode!r}"
        )
        assert e["ResourceArn"] == arn, f"exclusion read back ARN {e['ResourceArn']!r}, expected {arn!r}"
        tag_run = {t["Key"]: t["Value"] for t in e.get("Tags", [])}.get("sim2real-run")
        assert tag_run == run_tag, f"exclusion read back run tag {tag_run!r}, expected {run_tag!r}"

    by_egress = _select(ec2, mine + [{"Name": "internet-gateway-exclusion-mode", "Values": ["allow-egress"]}])
    assert set(by_egress) == {egress}, f"the allow-egress filter selected {len(by_egress)} of the two"
    by_both = _select(ec2, mine + [{"Name": "internet-gateway-exclusion-mode", "Values": ["allow-bidirectional"]}])
    assert set(by_both) == {both}, f"the allow-bidirectional filter selected {len(by_both)} of the two"
    by_arn = _select(ec2, [{"Name": "resource-arn", "Values": [subnet_arn]}])
    assert set(by_arn) == {both}, f"the subnet ARN filter selected {len(by_arn)} exclusion(s)"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
