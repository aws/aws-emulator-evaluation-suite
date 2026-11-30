"""w22n-instance-properties-platform-name-filter-key-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "w22n-instance-properties-platform-name-filter-key-rejected"
GROUP = "managed-node-filter-validation"
SERVICES = ["ssm"]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """DescribeInstanceProperties has no PlatformName filter key: a BeginWith filter on it is a
    ValidationException, while an Equal filter on PlatformTypes returns only Windows records.
    """
    ssm = ctx.client("ssm")
    ok = ssm.describe_instance_properties(FiltersWithOperator=[
        {"Key": "PlatformTypes", "Values": ["Windows"], "Operator": "Equal"}])["InstanceProperties"]
    assert {p.get("PlatformType") for p in ok} <= {"Windows"}, ok
    code, msg = _error(lambda: ssm.describe_instance_properties(FiltersWithOperator=[
        {"Key": "PlatformName", "Values": ["Microsoft Windows Server 2022"],
         "Operator": "BeginWith"}]))
    assert code == "ValidationException", (
        f"a PlatformName key must be refused with ValidationException, got {code!r}"
    )
    assert msg == "PlatformName filter Key is invalid.", f"expected the exact message, got {msg!r}"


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
