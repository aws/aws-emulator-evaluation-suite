"""describe-ec2-instance-limits-filters-by-type-and-location."""
from __future__ import annotations

from behavioral_harness import tags

CHECK = "describe-ec2-instance-limits-filters-by-type-and-location"
GROUP = "filtering"
SERVICES = ["gamelift"]

_TYPE = "c5.large"


def _well_formed(entry: dict) -> bool:
    used, limit = entry.get("CurrentInstances"), entry.get("InstanceLimit")
    return isinstance(used, int) and isinstance(limit, int) and 0 <= used and 0 <= limit


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """DescribeEC2InstanceLimits filtered by instance type returns one entry naming that type and the
    requested location: the home Region's entry equals the unfiltered listing's, a remote one is its own.
    """
    gl = ctx.client("gamelift")

    by_type = gl.describe_ec2_instance_limits(EC2InstanceType=_TYPE)["EC2InstanceLimits"]
    by_both = gl.describe_ec2_instance_limits(EC2InstanceType=_TYPE, Location=ctx.region)["EC2InstanceLimits"]
    everything = gl.describe_ec2_instance_limits()["EC2InstanceLimits"]

    for label, entries in (("type", by_type), ("type and Region", by_both)):
        keys = [(e.get("EC2InstanceType"), e.get("Location")) for e in entries]
        assert keys == [(_TYPE, ctx.region)], (
            f"filtering by {label} returned entries {keys!r}, expected one for {_TYPE!r} in {ctx.region!r}"
        )
        assert _well_formed(entries[0]), f"the {label} entry carries malformed counts: {entries[0]!r}"

    types = [e.get("EC2InstanceType") for e in everything]
    assert len(types) > 1 and len(set(types)) == len(types), (
        f"the unfiltered listing held {len(types)} entries, {len(types) - len(set(types))} of them repeated"
    )
    assert {e.get("Location") for e in everything} == {ctx.region}, (
        f"the unfiltered listing named locations {sorted({str(e.get('Location')) for e in everything})!r}"
    )
    same = [e for e in everything if e.get("EC2InstanceType") == _TYPE]
    assert same == [by_both[0]] == [by_type[0]], (
        f"the unfiltered {_TYPE} entries {same!r} differ from the filtered ones "
        f"{by_both[0]!r} and {by_type[0]!r}"
    )

    # A remote location of a fleet homed here. GameLift supports any supported Region as a remote
    # location of any home Region; us-east-1 and us-west-2 are both supported, so each stands in
    # for the other when the check itself runs there.
    remote = "us-east-1" if ctx.region != "us-east-1" else "us-west-2"
    away = gl.describe_ec2_instance_limits(EC2InstanceType=_TYPE, Location=remote)["EC2InstanceLimits"]
    keys = [(e.get("EC2InstanceType"), e.get("Location")) for e in away]
    assert keys == [(_TYPE, remote)], (
        f"filtering by the remote location {remote!r} returned entries {keys!r}"
    )
    assert _well_formed(away[0]), f"the remote location entry carries malformed counts: {away[0]!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
