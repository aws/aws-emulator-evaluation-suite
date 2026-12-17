"""describe-instance-types-architecture-filter-matches-processor-info."""
from __future__ import annotations

from behavioral_harness import tags

CHECK = "describe-instance-types-architecture-filter-matches-processor-info"
GROUP = "instance-type-discovery"
SERVICES = ["ec2"]

_FILTER = "processor-info.supported-architecture"
_PAGE = 100
_PAGE_LIMIT = 30


def _listing(ec2, filters: list[dict]) -> dict[str, list[str]]:
    """Every instance type the filters select, mapped to its SupportedArchitectures."""
    found: dict[str, list[str]] = {}
    kwargs: dict = {"MaxResults": _PAGE}
    if filters:
        kwargs["Filters"] = filters
    for _ in range(_PAGE_LIMIT):
        page = ec2.describe_instance_types(**kwargs)
        for item in page["InstanceTypes"]:
            name = item["InstanceType"]
            assert name not in found, f"{name!r} was listed on two pages of one walk"
            found[name] = list(item["ProcessorInfo"]["SupportedArchitectures"])
        token = page.get("NextToken")
        if not token:
            return found
        kwargs["NextToken"] = token
    raise AssertionError(f"the listing with filters {filters!r} did not end within {_PAGE_LIMIT} pages")


@tags("axis:happy-path", "cap:c3", "concern:representation", "plane:control")
def run(ctx) -> None:
    """The supported-architecture filter selects exactly the instance types whose ProcessorInfo lists
    that architecture, ORs multiple values, and matches values case-sensitively.

    Reference: https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_DescribeInstanceTypes.html
    """
    ec2 = ctx.client("ec2")
    everything = _listing(ec2, [])
    by_arch = {
        arch: {name for name, arches in everything.items() if arch in arches}
        for arch in ("arm64", "i386", "x86_64")
    }
    for arch, names in by_arch.items():
        assert names, f"the unfiltered listing names no instance type supporting {arch!r}"
    multi = by_arch["i386"] & by_arch["x86_64"]
    assert multi, "the unfiltered listing names no type supporting both i386 and x86_64"

    arm = _listing(ec2, [{"Name": _FILTER, "Values": ["arm64"]}])
    assert set(arm) == by_arch["arm64"], (
        f"filtering on arm64 must return the {len(by_arch['arm64'])} types whose ProcessorInfo lists "
        f"arm64; extra {sorted(set(arm) - by_arch['arm64'])!r}, missing "
        f"{sorted(by_arch['arm64'] - set(arm))!r}"
    )
    stray = sorted(name for name, arches in arm.items() if "arm64" not in arches)
    assert stray == [], f"types returned for arm64 whose own ProcessorInfo omits it: {stray!r}"

    legacy = _listing(ec2, [{"Name": _FILTER, "Values": ["i386"]}])
    assert set(legacy) == by_arch["i386"], (
        f"filtering on i386 must return exactly the types listing i386; extra "
        f"{sorted(set(legacy) - by_arch['i386'])!r}, missing {sorted(by_arch['i386'] - set(legacy))!r}"
    )
    assert multi <= set(legacy), (
        f"a type supporting both i386 and x86_64 matches an i386 filter; missing "
        f"{sorted(multi - set(legacy))!r}"
    )

    either = _listing(ec2, [{"Name": _FILTER, "Values": ["arm64", "i386"]}])
    union = by_arch["arm64"] | by_arch["i386"]
    assert set(either) == union, (
        f"two values in one filter select the union of both; extra {sorted(set(either) - union)!r}, "
        f"missing {sorted(union - set(either))!r}"
    )

    shouted = _listing(ec2, [{"Name": _FILTER, "Values": ["ARM64"]}])
    assert shouted == {}, (
        f"filter values are case-sensitive, so 'ARM64' matches nothing; it returned {sorted(shouted)!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
