"""ec2mr-inv-describe-regions-region-names-narrows-to-exactly-the-scenario-three."""

from __future__ import annotations

from behavioral_harness import tags

CHECK = "ec2mr-inv-describe-regions-region-names-narrows-to-exactly-the-scenario-three"
GROUP = "region-enumeration"
SERVICES = ["ec2"]

# Region NAMES are stable global identifiers; these three commercial regions need no opt-in, so the
# narrowing holds regardless of account posture.
_REGIONS = ("us-east-1", "us-west-1", "us-west-2")


@tags("axis:happy-path", "cap:c5", "concern:representation", "plane:control")
def run(ctx) -> None:
    """DescribeRegions' RegionNames narrowing returns exactly the requested rows, byte-identical
    to the unnarrowed enumeration; narrowing to one region does not collapse to everything.
    """
    e = ctx.client("ec2")

    full = {r["RegionName"]: r for r in e.describe_regions()["Regions"]}
    narrowed = e.describe_regions(RegionNames=list(_REGIONS))["Regions"]

    assert len(narrowed) == len(_REGIONS), (
        f"RegionNames named {len(_REGIONS)} regions but DescribeRegions returned {len(narrowed)}: "
        f"{[r.get('RegionName') for r in narrowed]!r}"
    )
    assert sorted(r["RegionName"] for r in narrowed) == sorted(_REGIONS), (
        f"asked for {sorted(_REGIONS)!r}, got {sorted(r['RegionName'] for r in narrowed)!r}"
    )

    for row in narrowed:
        name = row["RegionName"]
        assert name in full, (
            f"narrowing produced region {name!r} that the unnarrowed enumeration does not list; the "
            f"unnarrowed set was {sorted(full)!r}"
        )
        assert row == full[name], (
            f"region {name!r} differs between the narrowed and unnarrowed enumerations: narrowed "
            f"{row!r} vs full {full[name]!r}"
        )

    # A single-region narrowing is the degenerate case and must not collapse to "everything".
    one = e.describe_regions(RegionNames=[_REGIONS[0]])["Regions"]
    assert [r["RegionName"] for r in one] == [_REGIONS[0]], (
        f"narrowing to the single region {_REGIONS[0]!r} returned "
        f"{[r.get('RegionName') for r in one]!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
