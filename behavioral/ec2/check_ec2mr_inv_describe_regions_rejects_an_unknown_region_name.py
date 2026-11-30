"""ec2mr-inv-describe-regions-rejects-an-unknown-region-name."""

from __future__ import annotations

from behavioral_harness import tags

CHECK = "ec2mr-inv-describe-regions-rejects-an-unknown-region-name"
GROUP = "region-enumeration"
SERVICES = ["ec2"]

_REGIONS = ("us-east-1", "us-west-1", "us-west-2")
_BOGUS = "us-fake-1"
_BOGUS_2 = "us-fake-2"
_WRONG_CASE = _REGIONS[0].upper()


@tags("axis:rejection", "cap:c5", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A RegionNames entry that is not an exact, known region string is REFUSED, never silently
    dropped from the answer or case-normalised into the region it resembles; with several unknown
    names in one call, only the first is named in the rejection.
    """
    e = ctx.client("ec2")

    # Positive control FIRST, so a failure below cannot be a broken client.
    control = e.describe_regions(RegionNames=list(_REGIONS))["Regions"]
    assert sorted(r["RegionName"] for r in control) == sorted(_REGIONS), (
        f"positive control failed: asking for {sorted(_REGIONS)!r} returned "
        f"{sorted(r['RegionName'] for r in control)!r}"
    )

    # Break exactly one thing: one entry of the list is not a region.
    code, msg = _error(lambda: e.describe_regions(RegionNames=[_REGIONS[0], _BOGUS]))
    expected_msg = f"Invalid region: [{_BOGUS}]"
    assert (code, msg) == ("InvalidParameterValue", expected_msg), (
        f"DescribeRegions with the unknown region {_BOGUS!r} raised {(code, msg)!r}, expected "
        f"{('InvalidParameterValue', expected_msg)!r}"
    )

    # The bogus name alone is refused too, so the rejection is not an artefact of mixing.
    code_alone, msg_alone = _error(lambda: e.describe_regions(RegionNames=[_BOGUS]))
    assert (code_alone, msg_alone) == ("InvalidParameterValue", expected_msg), (
        f"DescribeRegions with only the unknown region {_BOGUS!r} raised "
        f"{(code_alone, msg_alone)!r}, expected {('InvalidParameterValue', expected_msg)!r}"
    )

    # A KNOWN region string in the wrong case is not normalised and not treated as a different,
    # merely-unrecognised name: it is refused by the same exact-match rule, naming the string as
    # given.
    code_case, msg_case = _error(lambda: e.describe_regions(RegionNames=[_WRONG_CASE]))
    expected_case_msg = f"Invalid region: [{_WRONG_CASE}]"
    assert (code_case, msg_case) == ("InvalidParameterValue", expected_case_msg), (
        f"DescribeRegions with {_WRONG_CASE!r} (region {_REGIONS[0]!r} wrong-cased) raised "
        f"{(code_case, msg_case)!r}, expected {('InvalidParameterValue', expected_case_msg)!r}"
    )

    # Two unknown names in the same call name only the FIRST one in the rejection: an agent that
    # fixes it and resubmits still has to discover the second typo on its own, not from this error.
    code_multi, msg_multi = _error(lambda: e.describe_regions(RegionNames=[_BOGUS, _BOGUS_2]))
    expected_multi_msg = f"Invalid region: [{_BOGUS}]"
    assert (code_multi, msg_multi) == ("InvalidParameterValue", expected_multi_msg), (
        f"DescribeRegions with two unknown regions {[_BOGUS, _BOGUS_2]!r} raised "
        f"{(code_multi, msg_multi)!r}, expected {('InvalidParameterValue', expected_multi_msg)!r}"
    )

    # Effect absent: neither bogus name entered the enumeration by any route.
    everything = {r["RegionName"] for r in e.describe_regions(AllRegions=True)["Regions"]}
    assert _BOGUS not in everything and _BOGUS_2 not in everything, (
        f"a rejected region name appears in the AllRegions enumeration: {sorted(everything)!r}"
    )

    # Positive control again, AFTER the rejections: the refused calls left the client usable and
    # the enumeration unchanged.
    after = e.describe_regions(RegionNames=list(_REGIONS))["Regions"]
    assert [r["RegionName"] for r in after] == [r["RegionName"] for r in control], (
        f"the enumeration changed across the rejected calls: {[r['RegionName'] for r in control]!r} "
        f"then {[r['RegionName'] for r in after]!r}"
    )


def _error(fn) -> tuple[str, str]:
    """The AWS (code, message) fn() raises.

    Raises when the call SUCCEEDS instead of returning a falsy sentinel.
    """
    from botocore.exceptions import ClientError

    try:
        fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message", "")
    raise AssertionError("the call succeeded; real AWS rejects it, so there is no error code")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
