"""spot-placement-scores-unknown-eleventh-region-name-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "spot-placement-scores-unknown-eleventh-region-name-rejected"
GROUP = "validation"
SERVICES = ["ec2"]

# Commercial Regions every account has enabled; only their names are sent, nothing is created there.
_KNOWN = (
    "us-east-1", "us-east-2", "us-west-1", "us-west-2", "eu-west-1",
    "eu-west-2", "eu-west-3", "eu-central-1", "eu-north-1", "ap-northeast-1",
)
_BOGUS = "us-nowhere-1"


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """GetSpotPlacementScores checks every RegionNames entry before keeping the ten best: an
    unknown name after ten real ones is refused with InvalidParameterValue naming it, and the ten
    real ones alone are each scored.
    """
    ec2 = ctx.client("ec2")
    ten = [ctx.region, *[r for r in _KNOWN if r != ctx.region][:9]]
    request = {"InstanceTypes": ["t3.micro"], "TargetCapacity": 1}

    try:
        answer = ec2.get_spot_placement_scores(RegionNames=[*ten, _BOGUS], **request)
    except ClientError as exc:
        error = exc.response["Error"]
    else:
        raise AssertionError(f"ten real Regions and {_BOGUS!r} were scored: {answer!r}")
    assert error["Code"] == "InvalidParameterValue", f"the unknown eleventh name gave {error!r}"
    want = f"Invalid value '{_BOGUS}' for RegionNames."
    assert error.get("Message") == want, f"expected message {want!r}, got {error.get('Message')!r}"

    scored = ec2.get_spot_placement_scores(RegionNames=ten, **request)["SpotPlacementScores"]
    got = sorted(s.get("Region") for s in scored)
    assert got == sorted(ten), f"ten real RegionNames scored {got!r}, expected {sorted(ten)!r}"
    off = [s for s in scored if not 1 <= s.get("Score", 0) <= 10]
    assert not off, f"scores outside 1..10: {off!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
