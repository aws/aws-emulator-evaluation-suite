"""ec2mr-usg-regionnames-surfaces-a-disabled-region-without-allregions."""
from __future__ import annotations

from behavioral_harness import tags

CHECK = "ec2mr-usg-regionnames-surfaces-a-disabled-region-without-allregions"
GROUP = 'security-group-usage-derivation'
SERVICES = ['ec2']


@tags("axis:happy-path", "cap:c5", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Naming a region in RegionNames surfaces it even when not opted in — AllRegions is not required.

    RegionNames is a pure name filter, independent of the opt-in gate that shapes the unflagged
    enumeration, and AllRegions=True changes nothing once the name is already given.
    """
    ec2 = ctx.client("ec2")

    # This uses a plain call, not a paginator, and this is why: the operation is not
    # pageable, so get_paginator would raise. can_paginate before get_paginator, always.
    assert ec2.can_paginate("describe_regions") is False, (
        "describe_regions reports itself pageable; real EC2 does not paginate it, and a check that "
        "reached for get_paginator on the strength of that would be grading a different API"
    )

    # Opt-in status varies by account (manual opt-in), so the not-opted-in region under test is
    # derived here, never pinned — pinning one would assert account posture, not service behavior.
    every = {r["RegionName"]: r["OptInStatus"] for r in ec2.describe_regions(AllRegions=True)["Regions"]}
    not_opted_in = sorted(name for name, status in every.items() if status == "not-opted-in")
    assert not_opted_in, (
        "this account has opted into every region, so the not-opted-in branch cannot be exercised — "
        "the distinction under test does not exist here"
    )
    target = not_opted_in[0]

    # Naming a real, disabled region without AllRegions=True is not an error — that is reserved for
    # a name that is not a region at all (RF: rejects-an-unknown-region-name) — and it is not
    # dropped either: it comes back, because RegionNames bypasses the opt-in gate by name.
    named = ec2.describe_regions(RegionNames=[target])["Regions"]
    assert [r["RegionName"] for r in named] == [target], (
        f"RegionNames=[{target!r}] without AllRegions returned "
        f"{[r.get('RegionName') for r in named]!r}, expected exactly [{target!r}] — naming a region "
        f"surfaces it regardless of whether it is opted in"
    )
    assert named[0]["OptInStatus"] == "not-opted-in", (
        f"{target!r} reports OptInStatus {named[0]['OptInStatus']!r} when named directly, expected "
        f"'not-opted-in'"
    )

    # AllRegions=True changes nothing once the name is already given: the flag widens the UNFILTERED
    # enumeration, it is not a second gate a named region must also clear.
    named_and_all = ec2.describe_regions(RegionNames=[target], AllRegions=True)["Regions"]
    assert named_and_all == named, (
        f"RegionNames=[{target!r}] returned {named!r} without AllRegions and {named_and_all!r} with "
        f"it; naming a region explicitly should not depend on the flag"
    )

    # Mixed with an opted-in region in the SAME call, still without AllRegions: both rows come back,
    # not just the opted-in one — RegionNames filters by name alone, never re-applies the opt-in gate.
    mixed = {r["RegionName"] for r in ec2.describe_regions(RegionNames=[target, ctx.region])["Regions"]}
    assert mixed == {target, ctx.region}, (
        f"RegionNames=[{target!r}, {ctx.region!r}] without AllRegions returned {sorted(mixed)!r}, "
        f"expected both names back"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
