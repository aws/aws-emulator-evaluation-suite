"""instance-types-from-requirements-ignores-spot-price-protection."""
from __future__ import annotations

from behavioral_harness import tags

CHECK = "instance-types-from-requirements-ignores-spot-price-protection"
GROUP = "attribute-based-selection"
SERVICES = ["ec2"]

_VCPUS = 2
_MEMORY_MIB = 4096


def _matching(ec2, **price) -> list[str]:
    """Every instance type the requirements match, across all pages."""
    requirements = {
        "VCpuCount": {"Min": _VCPUS, "Max": _VCPUS},
        "MemoryMiB": {"Min": _MEMORY_MIB, "Max": _MEMORY_MIB},
        **price,
    }
    names: list[str] = []
    pages = ec2.get_paginator("get_instance_types_from_instance_requirements").paginate(
        ArchitectureTypes=["x86_64"],
        VirtualizationTypes=["hvm"],
        InstanceRequirements=requirements,
        PaginationConfig={"PageSize": 10},
    )
    for page in pages:
        names.extend(t["InstanceType"] for t in page["InstanceTypes"])
    return names


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Listing types that match instance requirements takes no account of Spot price protection:
    the tightest threshold lists exactly the types the same requirements list without one.

    Reference: https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_InstanceRequirementsRequest.html
    """
    ec2 = ctx.client("ec2")

    plain = _matching(ec2)
    assert plain, "2 vCPUs and 4096 MiB on x86_64 hvm matched no instance type"
    assert len(plain) == len(set(plain)), f"a type was listed twice across pages: {plain!r}"

    shapes = {}
    for start in range(0, len(plain), 100):
        for info in ec2.describe_instance_types(InstanceTypes=plain[start:start + 100])["InstanceTypes"]:
            shapes[info["InstanceType"]] = (info["VCpuInfo"]["DefaultVCpus"], info["MemoryInfo"]["SizeInMiB"])
    off = {name: shape for name, shape in shapes.items() if shape != (_VCPUS, _MEMORY_MIB)}
    assert set(shapes) == set(plain) and not off, (
        f"described {len(shapes)} of {len(plain)} listed types; outside the requirements: {off!r}"
    )

    tight = _matching(ec2, SpotMaxPricePercentageOverLowestPrice=1)
    assert sorted(tight) == sorted(plain), (
        f"a 1% Spot price threshold changed the matching set: only with it {sorted(set(tight) - set(plain))!r}, "
        f"only without it {sorted(set(plain) - set(tight))!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
