"""instance-requirements-unsupported-baseline-family-matches-no-types."""
from __future__ import annotations

from behavioral_harness import tags

CHECK = "instance-requirements-unsupported-baseline-family-matches-no-types"
GROUP = "attribute-based-selection"
SERVICES = ["ec2"]

# Families the API documents as unsupported for performance protection.
_UNSUPPORTED = frozenset({
    "c1", "g3", "g3s", "hpc7g", "m1", "m2", "mac1", "mac2", "mac2-m1ultra", "mac2-m2",
    "mac2-m2pro", "p3dn", "p4d", "p5", "t1", "u-12tb1", "u-18tb1", "u-24tb1", "u-3tb1",
    "u-6tb1", "u-9tb1", "u7i-12tb", "u7in-16tb", "u7in-24tb", "u7in-32tb",
})
_SUPPORTED_REFERENCE = "c6i"
# One documented unsupported family probed in every run, whether or not the selection lists it.
_ALWAYS_PROBED = "m1"

# Small x86 shapes of both generations, so older families such as m1 and c1 match without a baseline.
_REQUIREMENTS = {
    "VCpuCount": {"Min": 1, "Max": 2},
    "MemoryMiB": {"Min": 1024, "Max": 8192},
    "InstanceGenerations": ["current", "previous"],
}


def _matching(ec2, baseline_family: str | None) -> set:
    """Every instance type the requirements select, across all pages."""
    requirements = dict(_REQUIREMENTS)
    if baseline_family is not None:
        requirements["BaselinePerformanceFactors"] = {
            "Cpu": {"References": [{"InstanceFamily": baseline_family}]}}
    pages = ec2.get_paginator("get_instance_types_from_instance_requirements").paginate(
        ArchitectureTypes=["x86_64"], VirtualizationTypes=["hvm", "paravirtual"],
        InstanceRequirements=requirements)
    return {t["InstanceType"] for p in pages for t in p.get("InstanceTypes", [])}


def _family(instance_type: str) -> str:
    return instance_type.split(".", 1)[0]


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A baseline family unsupported for performance protection selects no instance types, while a
    supported baseline selects a subset of the unbaselined matches with every unsupported family out.

    Reference: https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_PerformanceFactorReferenceRequest.html
    """
    ec2 = ctx.client("ec2")

    unbaselined = _matching(ec2, None)
    assert unbaselined, f"the requirements {_REQUIREMENTS!r} must match some instance types"
    unsupported_matches = {t for t in unbaselined if _family(t) in _UNSUPPORTED}

    baselined = _matching(ec2, _SUPPORTED_REFERENCE)
    assert baselined, f"a {_SUPPORTED_REFERENCE} baseline must still select some instance types"
    assert baselined <= unbaselined, (
        f"a baseline only narrows the selection; it added {sorted(baselined - unbaselined)!r}"
    )
    leaked = sorted(t for t in baselined if _family(t) in _UNSUPPORTED)
    assert leaked == [], f"a supported baseline must exclude unsupported families, but selected {leaked!r}"

    for family in sorted({_family(t) for t in unsupported_matches} | {_ALWAYS_PROBED}):
        selected = _matching(ec2, family)
        assert selected == set(), (
            f"the unsupported baseline family {family!r} must select nothing, got {sorted(selected)!r}"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
