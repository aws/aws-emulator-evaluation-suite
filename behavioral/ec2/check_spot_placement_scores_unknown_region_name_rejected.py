"""spot-placement-scores-unknown-region-name-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "spot-placement-scores-unknown-region-name-rejected"
GROUP = "validation"
SERVICES = ["ec2"]

_TYPES = ["m5.large", "c5.large", "r5.large"]


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; an unexpected success raises with the result."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


@tags("axis:rejection", "cap:c5", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """GetSpotPlacementScores refuses RegionNames holding a name that is no Region, while the
    same request naming only this Region is scored within it.

    Reference: https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_GetSpotPlacementScores.html
    """
    ec2 = ctx.client("ec2")
    bogus = ctx.unique_name("sim2real-region-").lower()

    accepted = ec2.get_spot_placement_scores(
        InstanceTypes=_TYPES, TargetCapacity=1, RegionNames=[ctx.region]
    )["SpotPlacementScores"]
    scored = {s["Region"] for s in accepted}
    assert scored == {ctx.region}, f"RegionNames=[{ctx.region!r}] scored {sorted(scored)!r}"

    got = _refusal(lambda: ec2.get_spot_placement_scores(
        InstanceTypes=_TYPES, TargetCapacity=1, RegionNames=[ctx.region, bogus]
    ))
    assert got == ("InvalidParameterValue", f"Invalid value '{bogus}' for RegionNames."), (
        f"a RegionNames entry that is no Region was refused with {got!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
