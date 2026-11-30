"""ec2mr-dvpc-describe-vpcs-rejects-misspelled-isdefault-filter."""

from __future__ import annotations

from behavioral_harness import tags

CHECK = "ec2mr-dvpc-describe-vpcs-rejects-misspelled-isdefault-filter"
GROUP = "default-vpc-region-enumeration-rejection"
SERVICES = ["ec2"]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """An unrecognised VPC filter name is rejected with an exact message naming it, not `Vpcs: []`.

    AWS accepts both `isDefault` and `is-default` but rejects the misspellings `isdefault` and
    `is_default` outright; a `Vpcs: []` answer for either would misread as "no default VPC here".
    """
    ec2 = ctx.client("ec2")
    # The run's shared network is a caller-created VPC, so it is a known non-default VPC whatever
    # default network the account holds.
    net = ctx.network().vpc_id

    # --- break exactly one thing: drop the separator entirely --------------------------------- #
    code, message = _error(lambda: ec2.describe_vpcs(
        Filters=[{"Name": "isdefault", "Values": ["true"]}]))
    assert code == "InvalidParameterValue", (
        f"the filter 'isdefault' returned {code!r}, expected 'InvalidParameterValue'. An empty Vpcs "
        f"list here would make a typo read as 'no default VPC in this region'"
    )
    assert message == "The filter 'isdefault' is invalid", (
        f"expected the message \"The filter 'isdefault' is invalid\", got {message!r}"
    )
    code, message = _error(lambda: ec2.describe_vpcs(
        Filters=[{"Name": "is_default", "Values": ["true"]}]))
    assert code == "InvalidParameterValue", (
        f"the filter 'is_default' (underscore) returned {code!r}, expected 'InvalidParameterValue'"
    )
    assert message == "The filter 'is_default' is invalid", (
        f"expected the message \"The filter 'is_default' is invalid\", got {message!r}"
    )

    # --- the contrast: both ACCEPTED spellings filter the same VPC ----------------------------- #
    # AWS also accepts `is-default`: an emulator that accepts only the camelCase form rejects a call
    # real AWS honours, the mirror-image failure. Scoped to the run's VPC by id, each spelling must
    # keep it for `false` and drop it for `true`, so a filter that is accepted but ignored fails.
    for spelling in ("isDefault", "is-default"):
        for value, want in (("false", [net]), ("true", [])):
            got = [v["VpcId"] for v in ec2.describe_vpcs(
                Filters=[{"Name": "vpc-id", "Values": [net]},
                         {"Name": spelling, "Values": [value]}])["Vpcs"]]
            assert got == want, (
                f"the accepted filter {spelling}={value} selected {got!r} for the non-default VPC "
                f"{net!r}, expected {want!r}; real AWS applies both spellings"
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
