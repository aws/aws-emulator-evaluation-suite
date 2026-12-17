"""instance-types-from-requirements-without-a-required-attribute-rejected."""
from __future__ import annotations

import copy

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "instance-types-from-requirements-without-a-required-attribute-rejected"
GROUP = "validation"
SERVICES = ["ec2"]

_FULL = {
    "ArchitectureTypes": ["x86_64"],
    "VirtualizationTypes": ["hvm"],
    "InstanceRequirements": {
        "VCpuCount": {"Min": 2, "Max": 2},
        "MemoryMiB": {"Min": 4096, "Max": 4096},
    },
}


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; a success raises naming what came back."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _missing(member: str) -> tuple[str, str]:
    return ("MissingParameter",
            f"The request must include the {member} parameter. Add the required parameter and "
            f"retry the request.")


def _missing_requirement(member: str) -> tuple[str, str]:
    return ("InvalidParameterValue",
            f"InstanceRequirements is missing the {member} parameter. Add {member}, and try again.")


def _without(*path: str) -> dict:
    request = copy.deepcopy(_FULL)
    holder = request
    for key in path[:-1]:
        holder = holder[key]
    del holder[path[-1]]
    return request


def _matches(ec2, request: dict) -> list[str]:
    names: list[str] = []
    for page in ec2.get_paginator("get_instance_types_from_instance_requirements").paginate(**request):
        names.extend(t["InstanceType"] for t in page["InstanceTypes"])
    return names


@tags("axis:rejection", "cap:c1", "cap:c5", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """GetInstanceTypesFromInstanceRequirements refuses a request missing any of ArchitectureTypes,
    VirtualizationTypes, VCpuCount or MemoryMiB; with all four it lists only types that meet them.

    Reference: https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/ec2-fleet-attribute-based-instance-type-selection.html
    """
    ec2 = ctx.client("ec2")
    # The SDK refuses these requests itself; the service's own answer is what is graded.
    raw = ctx.client("ec2", config=Config(parameter_validation=False))

    names = _matches(ec2, _FULL)
    assert names, "the complete request matched no instance type"
    assert len(names) == len(set(names)), f"the matches repeat a type: {sorted(names)!r}"
    described = []
    for start in range(0, len(names), 100):
        described.extend(ec2.describe_instance_types(
            InstanceTypes=names[start:start + 100])["InstanceTypes"])
    assert sorted(d["InstanceType"] for d in described) == sorted(names), (
        f"DescribeInstanceTypes returned {len(described)} of the {len(names)} matched types"
    )
    for info in described:
        shape = (info["VCpuInfo"]["DefaultVCpus"], info["MemoryInfo"]["SizeInMiB"],
                 "x86_64" in info["ProcessorInfo"]["SupportedArchitectures"],
                 "hvm" in info["SupportedVirtualizationTypes"])
        assert shape == (2, 4096, True, True), (
            f"{info['InstanceType']} matched but has (vCPUs, MiB, x86_64, hvm) {shape!r}"
        )

    cases = [
        (("ArchitectureTypes",), _missing("ArchitectureTypes")),
        (("VirtualizationTypes",), _missing("VirtualizationTypes")),
        (("InstanceRequirements", "VCpuCount"), _missing_requirement("VCpuCount")),
        (("InstanceRequirements", "MemoryMiB"), _missing_requirement("MemoryMiB")),
    ]
    for path, expected in cases:
        got = _refusal(lambda p=path: raw.get_instance_types_from_instance_requirements(
            **_without(*p)))
        assert got == expected, (
            f"the request without {'.'.join(path)} answered {got!r}"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
