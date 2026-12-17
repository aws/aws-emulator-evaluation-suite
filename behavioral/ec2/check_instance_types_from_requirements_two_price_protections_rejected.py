"""instance-types-from-requirements-two-price-protections-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "instance-types-from-requirements-two-price-protections-rejected"
GROUP = "attribute-based-selection"
SERVICES = ["ec2"]


def _ask(ec2, **price):
    return ec2.get_instance_types_from_instance_requirements(
        ArchitectureTypes=["arm64"],
        VirtualizationTypes=["hvm"],
        InstanceRequirements={
            "VCpuCount": {"Min": 2, "Max": 2},
            "MemoryMiB": {"Min": 4096, "Max": 4096},
            **price,
        },
    )


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; a success is itself a failure."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the request was accepted instead of refused: {answer!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Only one Spot price protection threshold may be set: naming both is refused, while
    either one alone is accepted for the same requirements.

    Reference: https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_InstanceRequirementsRequest.html
    """
    ec2 = ctx.client("ec2")

    lowest = _ask(ec2, SpotMaxPricePercentageOverLowestPrice=100)["InstanceTypes"]
    optimal = _ask(ec2, MaxSpotPriceAsPercentageOfOptimalOnDemandPrice=100)["InstanceTypes"]
    assert lowest and optimal, (
        f"each threshold alone should match types: lowest-price {lowest!r}, optimal {optimal!r}"
    )

    got = _refusal(lambda: _ask(
        ec2,
        SpotMaxPricePercentageOverLowestPrice=100,
        MaxSpotPriceAsPercentageOfOptimalOnDemandPrice=100,
    ))
    expected = (
        "InvalidParameterValue",
        "You can specify either SpotMaxPricePercentageOverLowestPrice or "
        "MaxSpotPriceAsPercentageOfOptimalOnDemandPrice to select instance types for Spot "
        "Instances based on price. Specify only one of these parameters, and try again.",
    )
    assert got == expected, f"expected {expected!r}, got {got!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
