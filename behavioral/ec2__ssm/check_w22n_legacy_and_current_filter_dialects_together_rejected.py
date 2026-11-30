"""w22n-legacy-and-current-filter-dialects-together-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "w22n-legacy-and-current-filter-dialects-together-rejected"
GROUP = "managed-node-filter-validation"
SERVICES = ["ssm"]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """The two filter dialects of DescribeInstanceInformation are mutually exclusive: sending
    `InstanceInformationFilterList` and `Filters` together is refused with ValidationException,
    while each alone, under the identical condition, is accepted and agrees on the instance ids.
    """
    ssm = ctx.client("ssm")
    legacy = [{"key": "PlatformTypes", "valueSet": ["Windows"]}]
    current = [{"Key": "PlatformTypes", "Values": ["Windows"]}]
    a = ssm.describe_instance_information(InstanceInformationFilterList=legacy)
    b = ssm.describe_instance_information(Filters=current)
    ids_a = sorted(i["InstanceId"] for i in a["InstanceInformationList"])
    ids_b = sorted(i["InstanceId"] for i in b["InstanceInformationList"])
    assert ids_a == ids_b, f"the two dialects disagree on the same condition: {ids_a!r} vs {ids_b!r}"
    expected = "Cannot use both legacy and new filter simultaneously."
    code, msg = _error(lambda: ssm.describe_instance_information(
        InstanceInformationFilterList=legacy, Filters=current))
    assert code == "ValidationException", (
        f"both dialects together must be refused with ValidationException, got {code!r}"
    )
    assert msg == expected, f"expected {expected!r}, got {msg!r}"


def _error(fn):
    """Call fn(); return its botocore error (code, message). An unexpected SUCCESS raises rather
    than surfacing as an error-code mismatch."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"real AWS refuses this call, but it SUCCEEDED and returned {result!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
