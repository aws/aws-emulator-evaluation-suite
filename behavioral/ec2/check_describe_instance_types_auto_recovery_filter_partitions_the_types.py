"""describe-instance-types-auto-recovery-filter-partitions-the-types."""
from __future__ import annotations

from behavioral_harness import tags

CHECK = "describe-instance-types-auto-recovery-filter-partitions-the-types"
GROUP = "instance-types"
SERVICES = ["ec2"]

# One family without instance storage and its local-NVMe sibling, so both answers occur.
_FAMILIES = ["c5.*", "c5d.*"]
# Simplified automatic recovery covers EBS-only types and excludes types with an instance store.
_EBS_ONLY = "c5.large"
_INSTANCE_STORE = "c5d.large"


def _types(ec2, extra_filters: list) -> dict:
    """Instance type name -> AutoRecoverySupported for the families, following every page."""
    filters = [{"Name": "instance-type", "Values": _FAMILIES}] + extra_filters
    found: dict = {}
    for page in ec2.get_paginator("describe_instance_types").paginate(
            Filters=filters, PaginationConfig={"PageSize": 100}):
        for info in page["InstanceTypes"]:
            found[info["InstanceType"]] = info["AutoRecoverySupported"]
    return found


@tags("axis:happy-path", "cap:c2", "cap:c5", "concern:representation", "plane:control")
def run(ctx) -> None:
    """The auto-recovery-supported filter splits instance types by their AutoRecoverySupported
    flag: true and false return disjoint sets that together are the unfiltered answer.
    """
    ec2 = ctx.client("ec2")
    every = _types(ec2, [])
    assert every, f"DescribeInstanceTypes returned no types for {_FAMILIES!r}"
    flags = {type(v).__name__ for v in every.values()}
    assert flags == {"bool"}, f"AutoRecoverySupported must be a boolean on every type; saw {flags!r}"

    yes = _types(ec2, [{"Name": "auto-recovery-supported", "Values": ["true"]}])
    no = _types(ec2, [{"Name": "auto-recovery-supported", "Values": ["false"]}])
    assert yes and no, (
        f"{_FAMILIES!r} should hold types on both sides of the filter; true gave {len(yes)}, "
        f"false gave {len(no)}")

    assert _EBS_ONLY in yes, (
        f"the EBS-only {_EBS_ONLY} must match auto-recovery-supported=true; true gave {sorted(yes)!r}")
    assert _INSTANCE_STORE in no, (
        f"the instance-store {_INSTANCE_STORE} must match auto-recovery-supported=false; "
        f"false gave {sorted(no)!r}")

    wrong_yes = sorted(t for t, flag in yes.items() if flag is not True)
    wrong_no = sorted(t for t, flag in no.items() if flag is not False)
    assert not wrong_yes, f"auto-recovery-supported=true returned types not flagged so: {wrong_yes!r}"
    assert not wrong_no, f"auto-recovery-supported=false returned types flagged true: {wrong_no!r}"

    expect_yes = {t for t, flag in every.items() if flag}
    expect_no = set(every) - expect_yes
    assert set(yes) == expect_yes, (
        f"the true filter must return every flagged type: missing {sorted(expect_yes - set(yes))!r}, "
        f"extra {sorted(set(yes) - expect_yes)!r}")
    assert set(no) == expect_no, (
        f"the false filter must return every unflagged type: missing {sorted(expect_no - set(no))!r}, "
        f"extra {sorted(set(no) - expect_no)!r}")

    both = _types(ec2, [{"Name": "auto-recovery-supported", "Values": ["true", "false"]}])
    assert set(both) == set(every), (
        f"both filter values together must give the unfiltered set; differ by "
        f"{sorted(set(both) ^ set(every))!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
