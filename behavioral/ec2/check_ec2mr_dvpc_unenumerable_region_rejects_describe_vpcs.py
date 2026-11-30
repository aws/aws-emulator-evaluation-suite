"""ec2mr-dvpc-unenumerable-region-rejects-describe-vpcs."""

from __future__ import annotations

from behavioral_harness import tags

CHECK = "ec2mr-dvpc-unenumerable-region-rejects-describe-vpcs"
GROUP = "default-vpc-region-enumeration-rejection"
SERVICES = ["ec2"]


@tags("axis:rejection", "cap:c5", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """DescribeVpcs against a region the account never opted into fails AuthFailure, not an empty
    200 — the body a reachable region with no default VPC returns. It creates nothing of its own.
    """
    ec2 = ctx.client("ec2")

    # DescribeRegions without AllRegions returns only the regions this account can actually reach;
    # with AllRegions it returns every region plus an OptInStatus.
    enumerable = {r["RegionName"] for r in ec2.describe_regions()["Regions"]}
    every = {r["RegionName"]: r["OptInStatus"] for r in
             ec2.describe_regions(AllRegions=True)["Regions"]}
    assert enumerable, "describe_regions() returned no regions at all"
    assert enumerable < set(every), (
        f"describe_regions() returned {len(enumerable)} regions and describe_regions(AllRegions=True) "
        f"returned {len(every)}; the narrow call must be a STRICT subset, or opt-in has no meaning"
    )
    assert enumerable == {r for r, s in every.items() if s != "not-opted-in"}, (
        f"describe_regions() returned {sorted(enumerable)!r}, which is not the set of regions whose "
        f"OptInStatus is anything other than 'not-opted-in': "
        f"{sorted(r for r, s in every.items() if s != 'not-opted-in')!r}"
    )

    not_opted_in = sorted(r for r, s in every.items() if s == "not-opted-in")
    assert not_opted_in, (
        "this account has opted into every region, so the unenumerable branch cannot be exercised — "
        "the distinction under test does not exist here"
    )

    # --- the rejection: an unenumerable region refuses the call ------------------------------- #
    target = not_opted_in[0]
    expected_message = "AWS was not able to validate the provided access credentials"
    code, message = _error(lambda: ctx.client("ec2", region=target).describe_vpcs(
        Filters=[{"Name": "isDefault", "Values": ["true"]}]))
    assert code == "AuthFailure", (
        f"DescribeVpcs in the not-opted-in region {target!r} returned {code!r}, expected "
        f"'AuthFailure'. An empty Vpcs list here is the WRONG answer: it is the same body a region "
        f"with no default VPC returns"
    )
    assert message == expected_message, (
        f"expected the AuthFailure message {expected_message!r}, got {message!r}"
    )
    # The effect is absent in the strongest available sense: there is no body at all, so no Vpcs key
    # can be misread as an enumerated-and-empty result.
    assert target not in enumerable, (
        f"{target!r} rejects DescribeVpcs yet appears in describe_regions()' enumerable set "
        f"{sorted(enumerable)!r} — the two views of reachability disagree"
    )

    # --- the positive control: an enumerable region ANSWERS the same filter, with a body ------ #
    assert ctx.region in enumerable, (
        f"the check's own region {ctx.region!r} is not in the enumerable set {sorted(enumerable)!r}"
    )
    # The run's network is caller-created, so it is a VPC this region holds whatever default
    # network the account has; the filter names it by id and the answer is exact.
    net = ctx.network().vpc_id
    vpcs = ctx.client("ec2", region=ctx.region).describe_vpcs(
        Filters=[{"Name": "isDefault", "Values": ["false"]},
                 {"Name": "vpc-id", "Values": [net]}])["Vpcs"]
    assert [(v["VpcId"], v["IsDefault"]) for v in vpcs] == [(net, False)], (
        f"the control region {ctx.region!r} returned "
        f"{[(v['VpcId'], v.get('IsDefault')) for v in vpcs]!r} for the run's network {net!r}, "
        f"expected [({net!r}, False)] — the control must SUCCEED with a body, so that the "
        f"rejection above is the only difference between the two calls"
    )

    # --- and the same filter, ACCEPTED, returns an empty list for the complementary query ----- #
    # An accepted filter that matches nothing answers 200 with an empty set: the body the rejection
    # above must not be confused with.
    none_default = ctx.client("ec2", region=ctx.region).describe_vpcs(
        Filters=[{"Name": "isDefault", "Values": ["true"]},
                 {"Name": "vpc-id", "Values": [net]}])["Vpcs"]
    assert none_default == [], (
        f"the accepted-but-matching-nothing form returned {none_default!r}, expected an empty list; "
        f"this is the body that means 'enumerated, and there is no default VPC'"
    )


def _error(fn) -> tuple[str, str]:
    """The (code, message) fn() raises; RAISES when the call unexpectedly succeeds."""
    from botocore.exceptions import ClientError

    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError("the call succeeded; real AWS rejects it, so there is no error code")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
