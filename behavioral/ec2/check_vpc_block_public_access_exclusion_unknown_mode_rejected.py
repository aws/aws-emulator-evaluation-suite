"""vpc-block-public-access-exclusion-unknown-mode-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "vpc-block-public-access-exclusion-unknown-mode-rejected"
GROUP = "validation"
SERVICES = ["ec2"]

_GONE = "InvalidVpcBlockPublicAccessExclusionId.NotFound"


def _shape_checked(value, prefix: str, what: str) -> str:
    """Hand value back only when it reads as prefix and 17 lowercase hex digits, as EC2 ids do."""
    if not (isinstance(value, str) and re.fullmatch(re.escape(prefix) + "[0-9a-f]{17}", value)):
        head, _, tail = value.rpartition("-") if isinstance(value, str) else ("", "", "")
        raise AssertionError(
            f"{what} is not {prefix} followed by 17 hex digits (prefix {head!r}, {len(tail)} trailing characters)"
        )
    return value


def _tags(ctx, kind: str, label: str) -> list:
    return [{
        "ResourceType": kind,
        "Tags": [
            {"Key": "Name", "Value": ctx.unique_name(f"sim2real-{label}-")},
            {"Key": "sim2real", "Value": CHECK},
        ],
    }]


def _refusal(fn) -> tuple:
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the request was expected to be refused but succeeded: {result!r}")


def _for_vpc(ec2, arn: str) -> dict:
    found = {}
    token = None
    for _ in range(20):
        kwargs = {"Filters": [{"Name": "resource-arn", "Values": [arn]}], "MaxResults": 100}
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


@tags("axis:rejection", "cap:c4", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateVpcBlockPublicAccessExclusion refuses an InternetGatewayExclusionMode outside its enum and
    excludes nothing, while allow-bidirectional for the same VPC is accepted.
    """
    ec2 = ctx.client("ec2")
    left = ctx.time_left()
    left = 1500.0 if left is None else left
    budget = max(60.0, min(600.0, left / 3))

    vpc = ec2.create_vpc(CidrBlock="10.93.0.0/16", TagSpecifications=_tags(ctx, "vpc", "bpa-mode-vpc"))["Vpc"][
        "VpcId"
    ]
    _shape_checked(vpc, "vpc-", "the VpcId")
    ctx.on_cleanup(lambda v=vpc: ec2.delete_vpc(VpcId=v))
    arn = f"arn:aws:ec2:{ctx.region}:{ctx.account}:vpc/{vpc}"

    bad = "allow-ingress"
    code, message = _refusal(lambda: ec2.create_vpc_block_public_access_exclusion(
        VpcId=vpc, InternetGatewayExclusionMode=bad,
        TagSpecifications=_tags(ctx, "vpc-block-public-access-exclusion", "bpa-mode-bad"),
    ))
    expected = (
        f"Value ({bad}) for parameter internetGatewayExclusionMode is invalid. "
        "Must be one of: allow-bidirectional, allow-egress"
    )
    assert (code, message) == ("InvalidParameterValue", expected), (
        f"an unknown mode was refused as {code!r}: {message!r}"
    )
    assert _for_vpc(ec2, arn) == {}, "the refused request left an exclusion on the VPC"

    accepted = ec2.create_vpc_block_public_access_exclusion(
        VpcId=vpc, InternetGatewayExclusionMode="allow-bidirectional",
        TagSpecifications=_tags(ctx, "vpc-block-public-access-exclusion", "bpa-mode-good"),
    )["VpcBlockPublicAccessExclusion"]["ExclusionId"]
    _shape_checked(accepted, "vpcbpa-exclude-", "the ExclusionId")

    def _delete(e=accepted):
        try:
            ec2.delete_vpc_block_public_access_exclusion(ExclusionId=e)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != _GONE:
                raise
        _wait_for(lambda: _state(ec2, e), lambda s: s in ("delete-complete", "absent"), "exclusion deleted", 700.0)

    ctx.on_cleanup(_delete)
    listed = _wait_for(
        lambda: _for_vpc(ec2, arn),
        lambda got: accepted in got and got[accepted]["State"] in ("create-complete", "create-failed"),
        "the accepted exclusion settled", budget,
    )
    assert set(listed) == {accepted}, f"the VPC has {len(listed)} exclusion(s); expected only the accepted one"
    assert listed[accepted]["State"] == "create-complete", f"the exclusion ended {listed[accepted]['State']!r}"
    assert listed[accepted]["InternetGatewayExclusionMode"] == "allow-bidirectional", (
        f"mode read back {listed[accepted]['InternetGatewayExclusionMode']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
