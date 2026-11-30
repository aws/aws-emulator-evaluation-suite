"""ddb-ltr-list-tables-in-a-not-opted-in-region-rejected."""

from __future__ import annotations

from behavioral_harness import tags

CHECK = "ddb-ltr-list-tables-in-a-not-opted-in-region-rejected"
GROUP = "table-inventory-region-sweep"
SERVICES = ["dynamodb", "ec2"]


@tags("axis:rejection", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """ListTables in a region the account has not opted into is refused UnrecognizedClientException,
    not an empty 200; the same call in the account's own region succeeds (positive control).
    """
    ec2 = ctx.client("ec2")
    enabled = {r["RegionName"] for r in ec2.describe_regions()["Regions"]}
    off = sorted(r["RegionName"] for r in ec2.describe_regions(
        AllRegions=True, Filters=[{"Name": "opt-in-status", "Values": ["not-opted-in"]}])["Regions"])
    assert off, "DescribeRegions(AllRegions=True) reports no not-opted-in region to probe"
    assert not (set(off) & enabled), (
        f"regions {sorted(set(off) & enabled)!r} are both not-opted-in and in the enabled set"
    )
    region = off[0]
    expected_message = "The security token included in the request is invalid."

    code, message = _error(lambda: ctx.client("dynamodb", region=region).list_tables())
    assert code == "UnrecognizedClientException", (
        f"ListTables in the not-opted-in region {region!r} raised {code!r}, expected UnrecognizedClientException"
    )
    assert message == expected_message, (
        f"expected the UnrecognizedClientException message {expected_message!r}, got {message!r}"
    )
    page = ctx.client("dynamodb").list_tables(Limit=1)
    assert isinstance(page.get("TableNames"), list), (
        f"the control ListTables in {ctx.region} returned {page!r}"
    )


def _error(fn) -> tuple[str, str]:
    """The (code, message) fn() raises; an AssertionError when it succeeds (real AWS rejects it)."""
    from botocore.exceptions import ClientError

    try:
        fn()
    except ClientError as exc:
        error = exc.response["Error"]
        return error["Code"], error["Message"]
    raise AssertionError("the call succeeded; real AWS rejects it")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
