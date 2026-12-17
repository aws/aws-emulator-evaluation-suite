"""hibernation-supported-filter-partitions-instance-types-by-their-flag."""
from __future__ import annotations

from behavioral_harness import tags

CHECK = "hibernation-supported-filter-partitions-instance-types-by-their-flag"
GROUP = "instance-types"
SERVICES = ["ec2"]


def _types(ec2, filters: list[dict]) -> dict[str, object]:
    """Every instance type the filters select, mapped to its HibernationSupported flag."""
    seen: dict[str, object] = {}
    pages = ec2.get_paginator("describe_instance_types").paginate(
        Filters=filters, PaginationConfig={"PageSize": 100})
    for page in pages:
        for info in page["InstanceTypes"]:
            name = info["InstanceType"]
            assert name not in seen, f"{name!r} was listed twice across the pages"
            seen[name] = info.get("HibernationSupported")
    return seen


@tags("axis:happy-path", "cap:c5", "concern:representation", "plane:control")
def run(ctx) -> None:
    """The hibernation-supported filter splits the Region's instance types by HibernationSupported:
    true and false select disjoint sets whose union is the unfiltered list, and values match case.

    Reference: https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_DescribeInstanceTypes.html
    """
    ec2 = ctx.client("ec2")

    everything = _types(ec2, [])
    able = _types(ec2, [{"Name": "hibernation-supported", "Values": ["true"]}])
    unable = _types(ec2, [{"Name": "hibernation-supported", "Values": ["false"]}])

    assert able, "the filter value 'true' selected no instance type"
    assert unable, "the filter value 'false' selected no instance type"
    wrong_true = sorted(t for t, flag in able.items() if flag is not True)
    wrong_false = sorted(t for t, flag in unable.items() if flag is not False)
    assert not wrong_true, f"'true' selected types not flagged HibernationSupported: {wrong_true[:10]!r}"
    assert not wrong_false, f"'false' selected types flagged otherwise: {wrong_false[:10]!r}"

    both = sorted(set(able) & set(unable))
    assert not both, f"types selected by both values: {both[:10]!r}"
    missing = sorted(set(everything) - set(able) - set(unable))
    extra = sorted((set(able) | set(unable)) - set(everything))
    assert not missing and not extra, (
        f"the two filtered sets do not cover the unfiltered list: missing {missing[:10]!r}, "
        f"extra {extra[:10]!r}"
    )
    flags = {t: everything[t] for t in able} | {t: everything[t] for t in unable}
    assert flags == able | unable, "the unfiltered list reports a different flag than the filtered one"

    upper = _types(ec2, [{"Name": "hibernation-supported", "Values": ["TRUE"]}])
    assert upper == {}, (
        f"the value 'TRUE' selected {len(upper)} types though filter values match case: "
        f"{sorted(upper)[:10]!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
