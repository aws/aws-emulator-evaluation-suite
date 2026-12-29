"""region-opt-status-invalid-region-name-denied."""
from __future__ import annotations

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'region-opt-status-invalid-region-name-denied'
GROUP = 'regions'
SERVICES = ['account']

_OVER_BOUND = "zz-example-" + "q" * 40  # 51 characters, one past the 50-character bound


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A Region name past the 50-character bound, or empty, is refused at authorization as an
    invalid target Region, while the caller's own Region reads back its opt-in status.
    """
    acct = ctx.client("account")
    caller = ctx.client("sts").get_caller_identity()["Arn"]

    own = acct.get_region_opt_status(RegionName=ctx.region)
    assert own["RegionName"] == ctx.region, (
        f"the status read echoed Region {own['RegionName']!r}, expected {ctx.region!r}"
    )
    assert own["RegionOptStatus"] in ("ENABLED", "ENABLED_BY_DEFAULT"), (
        f"the Region the call is made in reads as {own['RegionOptStatus']!r}"
    )

    expected = (
        "AccessDeniedException",
        f"User: {caller} is not authorized to perform: account:GetRegionOptStatus "
        "(You specified an invalid target region.)",
    )
    assert len(_OVER_BOUND) == 51
    got = _refusal(lambda: acct.get_region_opt_status(RegionName=_OVER_BOUND))
    assert got == expected, f"a 51-character Region name was refused with {got!r}"

    # The SDK refuses an empty name before sending it; the service must refuse it too.
    raw = ctx.client("account", config=Config(parameter_validation=False))
    got = _refusal(lambda: raw.get_region_opt_status(RegionName=""))
    assert got == expected, f"an empty Region name was refused with {got!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
