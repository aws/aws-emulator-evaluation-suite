"""ec2mr-inv-describe-regions-all-regions-flag-adds-only-not-opted-in-regions."""

from __future__ import annotations

from behavioral_harness import tags

CHECK = "ec2mr-inv-describe-regions-all-regions-flag-adds-only-not-opted-in-regions"
GROUP = "region-enumeration"
SERVICES = ["ec2"]

# The scenario's three regions, in order. Region NAMES are stable global identifiers, unlike AZ
# names, which are per-account aliases for different physical zones and must always be derived.
_REGIONS = ("us-east-1", "us-west-1", "us-west-2")


@tags("axis:happy-path", "cap:c5", "concern:representation", "plane:control")
def run(ctx) -> None:
    """AllRegions widens DescribeRegions to a strict superset of the default enumeration, and every
    region it adds is not-opted-in. The two calls must also agree row-for-row, on OptInStatus and
    Endpoint, for every region they share.
    """
    e = ctx.client("ec2")

    default_rows = {r["RegionName"]: r for r in e.describe_regions()["Regions"]}
    all_rows = {r["RegionName"]: r for r in e.describe_regions(AllRegions=True)["Regions"]}

    assert default_rows, "DescribeRegions returned no regions at all"
    assert all_rows, "DescribeRegions(AllRegions=True) returned no regions at all"

    absent = sorted(set(default_rows) - set(all_rows))
    assert not absent, (
        f"AllRegions=True must be a superset of the default enumeration, but it omits {absent!r}"
    )
    # A COUNT comparison rather than a truthiness test on the difference set: `assert added` passes on
    # any non-empty collection, including one an emulator produced by returning a longer list that
    # happens to share no members with the shorter one.
    assert len(all_rows) > len(default_rows), (
        f"AllRegions=True returned {len(all_rows)} regions and the default enumeration returned "
        f"{len(default_rows)}; the flag exists to reveal regions that are NOT opted in, and a "
        f"commercial partition always has some. Default set was {sorted(default_rows)!r}"
    )
    added = sorted(set(all_rows) - set(default_rows))
    assert len(added) == len(all_rows) - len(default_rows), (
        f"AllRegions=True returned {len(all_rows) - len(default_rows)} more regions than the default "
        f"enumeration, but only {len(added)} of them are absent from it: {added!r}"
    )

    for name in added:
        status = all_rows[name].get("OptInStatus")
        assert status == "not-opted-in", (
            f"region {name!r} appears only under AllRegions=True, so it must report OptInStatus "
            f"'not-opted-in'; it reports {status!r}"
        )

    # The shared rows must AGREE. An emulator that recomputes OptInStatus per call would let the same
    # region read as enabled under one flag and disabled under the other.
    for name in sorted(set(default_rows) & set(all_rows)):
        d, a = default_rows[name], all_rows[name]
        assert d.get("OptInStatus") == a.get("OptInStatus"), (
            f"region {name!r} reports OptInStatus {d.get('OptInStatus')!r} unflagged and "
            f"{a.get('OptInStatus')!r} under AllRegions=True"
        )
        assert d.get("Endpoint") == a.get("Endpoint"), (
            f"region {name!r} reports Endpoint {d.get('Endpoint')!r} unflagged and "
            f"{a.get('Endpoint')!r} under AllRegions=True"
        )

    for name in _REGIONS:
        assert name in all_rows, (
            f"scenario region {name!r} is absent even from AllRegions=True: {sorted(all_rows)!r}"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
