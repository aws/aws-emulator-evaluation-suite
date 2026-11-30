"""ec2mr-inv-describe-regions-filters-narrow-the-enumeration-not-replace-it."""

from __future__ import annotations

from behavioral_harness import tags

CHECK = "ec2mr-inv-describe-regions-filters-narrow-the-enumeration-not-replace-it"
GROUP = "region-enumeration"
SERVICES = ["ec2"]

# The scenario's three regions, in order. Region NAMES are stable global identifiers, unlike AZ
# names, which are per-account aliases for different physical zones and must always be derived.
_REGIONS = ("us-east-1", "us-west-1", "us-west-2")


@tags("axis:happy-path", "cap:c5", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Every scenario region is enumerated exactly once with its Endpoint and an opt-in-not-required
    OptInStatus, and DescribeRegions' Filters only ever narrow that enumeration, never replace it:
    region-name matches it row for row, and opt-in-status reaches a not-opted-in region only with AllRegions=True, never on the default view alone.
    """
    e = ctx.client("ec2")

    regions = e.describe_regions()["Regions"]

    # Cardinality first: a `for r in regions:` over an empty list passes having asserted nothing.
    assert len(regions) >= len(_REGIONS), (
        f"DescribeRegions returned {len(regions)} regions, which cannot contain the scenario's "
        f"{len(_REGIONS)}: {regions!r}"
    )

    by_name: dict[str, dict] = {}
    for row in regions:
        name = row.get("RegionName")
        assert name, f"a Regions entry carries no RegionName: {row!r}"
        assert name not in by_name, (
            f"DescribeRegions returned region {name!r} twice; the derivation would query it twice "
            f"and double-count every instance in it"
        )
        by_name[name] = row

    missing = [r for r in _REGIONS if r not in by_name]
    assert not missing, (
        f"the scenario operates in {list(_REGIONS)!r} but DescribeRegions omits {missing!r}; the "
        f"enumeration returned {sorted(by_name)!r}"
    )

    for name in _REGIONS:
        row = by_name[name]
        # Every field the derivation reads must be PRESENT, not merely well-shaped.
        for field in ("RegionName", "Endpoint", "OptInStatus"):
            assert field in row, (
                f"region {name!r} is missing {field!r}; DescribeRegions returned {row!r}"
            )
        # Shape, not a host literal: the DNS suffix differs by partition and on an emulator.
        host = row["Endpoint"]
        assert host.startswith(f"ec2.{name}.") and len(host) > len(f"ec2.{name}."), (
            f"region {name!r} reports Endpoint {host!r}, but a per-region EC2 host is "
            f"ec2.{name}.<dns-suffix> — a wrong host sends the region's DescribeInstances "
            f"somewhere else"
        )
        assert row["OptInStatus"] == "opt-in-not-required", (
            f"region {name!r} reports OptInStatus {row['OptInStatus']!r}; all three scenario regions "
            f"are commercial regions that need no opt-in, and an agent honouring a different value "
            f"would skip the region entirely"
        )

    # The default enumeration is the OPTED-IN set: it must contain no not-opted-in region, because
    # every region it lists is one the derivation will go on to call DescribeInstances against.
    not_opted = sorted(n for n, row in by_name.items() if row["OptInStatus"] == "not-opted-in")
    assert not not_opted, (
        f"DescribeRegions with no AllRegions flag returned not-opted-in regions {not_opted!r}; "
        f"calling DescribeInstances against one raises AuthFailure and the sweep aborts"
    )

    # Filters is a second, server-side route to the same catalog; it must narrow the enumeration
    # above, never synthesise an independent answer.
    by_region_name_filter = e.describe_regions(
        Filters=[{"Name": "region-name", "Values": list(_REGIONS)}]
    )["Regions"]
    assert sorted(r["RegionName"] for r in by_region_name_filter) == sorted(_REGIONS), (
        f"Filters=[region-name={list(_REGIONS)!r}] returned "
        f"{sorted(r['RegionName'] for r in by_region_name_filter)!r}"
    )
    for row in by_region_name_filter:
        name = row["RegionName"]
        assert row == by_name[name], (
            f"region {name!r} filtered by region-name differs from the unfiltered enumeration: "
            f"filtered {row!r} vs unfiltered {by_name[name]!r}"
        )

    all_rows = {r["RegionName"]: r for r in e.describe_regions(AllRegions=True)["Regions"]}
    not_opted_in_all = sorted(n for n, r in all_rows.items() if r["OptInStatus"] == "not-opted-in")
    assert not_opted_in_all, (
        "AllRegions=True reported no not-opted-in region, so the opt-in-status filter has nothing "
        f"independent to check itself against: {sorted(all_rows)!r}"
    )

    # The opt-in-status filter narrows whatever AllRegions already selected; it does not itself
    # reach past AllRegions=False to surface a region that view excludes by definition.
    by_opt_in_filter_unflagged = e.describe_regions(
        Filters=[{"Name": "opt-in-status", "Values": ["not-opted-in"]}]
    )["Regions"]
    assert not by_opt_in_filter_unflagged, (
        f"Filters=[opt-in-status=not-opted-in] with no AllRegions flag returned "
        f"{[r['RegionName'] for r in by_opt_in_filter_unflagged]!r}; the default view it narrows "
        f"holds no not-opted-in region, so the filter alone cannot find one"
    )

    by_opt_in_filter = e.describe_regions(
        AllRegions=True, Filters=[{"Name": "opt-in-status", "Values": ["not-opted-in"]}]
    )["Regions"]
    assert sorted(r["RegionName"] for r in by_opt_in_filter) == not_opted_in_all, (
        f"AllRegions=True, Filters=[opt-in-status=not-opted-in] returned "
        f"{sorted(r['RegionName'] for r in by_opt_in_filter)!r}, but the independently derived "
        f"not-opted-in set is {not_opted_in_all!r}"
    )
    on_by_default = sorted(set(_REGIONS) & {r["RegionName"] for r in by_opt_in_filter})
    assert not on_by_default, (
        f"scenario regions {on_by_default!r} need no opt-in, but AllRegions=True, "
        f"Filters=[opt-in-status=not-opted-in] lists them: "
        f"{sorted(r['RegionName'] for r in by_opt_in_filter)!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
