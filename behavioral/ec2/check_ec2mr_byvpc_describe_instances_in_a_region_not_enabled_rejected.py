"""ec2mr-byvpc-describe-instances-in-a-region-not-enabled-rejected."""

from __future__ import annotations


from behavioral_harness import tags

CHECK = "ec2mr-byvpc-describe-instances-in-a-region-not-enabled-rejected"
GROUP = "vpc-grouping"
SERVICES = ["ec2"]


@tags("axis:rejection", "cap:c5", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """DescribeInstances against a region the account has never opted into fails AuthFailure before
    any Filters value is evaluated — not an empty 200, which is indistinguishable from a reachable
    region with no matching instances.
    """

    ec2 = ctx.client("ec2")
    status = {r["RegionName"]: r["OptInStatus"]
              for r in ec2.describe_regions(AllRegions=True)["Regions"]}
    assert len(status) > 20, (
        f"DescribeRegions(AllRegions=True) should enumerate the whole partition; it returned "
        f"{len(status)} regions"
    )
    disabled = sorted(r for r, s in status.items() if s == "not-opted-in")
    assert disabled, (
        f"this check needs at least one region the account has not opted into; every region reads "
        f"{sorted(set(status.values()))!r}"
    )
    assert status[ctx.region] == "opt-in-not-required", (
        f"the region {ctx.region!r} must be one that needs no opt-in; it reads "
        f"{status[ctx.region]!r}"
    )

    target_region = disabled[0]
    target = ctx.client("ec2", region=target_region)
    bogus_filter = [{"Name": "vpc-id", "Values": ["vpc-00000000000000000"]}]
    expected_message = "AWS was not able to validate the provided access credentials"

    code, message = _error(lambda: target.describe_instances())
    assert code == "AuthFailure", (
        f"DescribeInstances against {target_region!r}, which this account has not enabled, must "
        f"fail AuthFailure; got {code!r}"
    )
    assert message == expected_message, (
        f"expected the AuthFailure message {expected_message!r}, got {message!r}"
    )

    # The same rejection holds with a Filters value present: the region is refused before any
    # parameter is evaluated, so a bogus vpc-id does not turn the rejection into an empty match.
    filtered_code, filtered_message = _error(lambda: target.describe_instances(Filters=bogus_filter))
    assert filtered_code == "AuthFailure", (
        f"DescribeInstances with a Filters value against {target_region!r} must still fail "
        f"AuthFailure; filters are never evaluated against a region we cannot reach. Got "
        f"{filtered_code!r}"
    )
    assert filtered_message == expected_message, (
        f"the filtered call's AuthFailure message must be identical to the unfiltered one; got "
        f"{filtered_message!r}"
    )

    # Positive control: the enabled region answers both forms with a body, not an error -- the
    # refusal above is about the region, not the credentials, the operation or the filter.
    ok = ec2.describe_instances()
    assert isinstance(ok.get("Reservations"), list), (
        f"DescribeInstances in the enabled region {ctx.region!r} must return a Reservations list; "
        f"got {ok!r}"
    )
    ok_filtered = ec2.describe_instances(Filters=bogus_filter)
    assert ok_filtered["Reservations"] == [], (
        f"the same bogus vpc-id filter in the enabled region {ctx.region!r} must succeed with an "
        f"EMPTY Reservations list, the body a rejected region must never be confused with; got "
        f"{ok_filtered['Reservations']!r}"
    )


def _error(fn) -> tuple[str, str]:
    """The (code, message) fn() raises.

    Raises when the call SUCCEEDS rather than returning a falsy sentinel.
    """
    from botocore.exceptions import ClientError

    try:
        fn()
    except ClientError as exc:
        error = exc.response["Error"]
        return error["Code"], error["Message"]
    raise AssertionError("the call succeeded; real AWS rejects it, so there is no error code")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
