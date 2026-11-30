"""w22n-tag-filter-mixed-with-a-platform-filter-rejected-on-both-node-apis."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "w22n-tag-filter-mixed-with-a-platform-filter-rejected-on-both-node-apis"
GROUP = "managed-node-filter-validation"
SERVICES = ["ssm"]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A `tag:` filter mixed with PlatformTypes is a ValidationException on both
    DescribeInstanceInformation and DescribeInstanceProperties, while tag + tag and
    InstanceIds + PlatformTypes are accepted.
    """
    ssm = ctx.client("ssm")
    tok = ctx.unique_name("sim2real-w22n-")
    unknown = "i-0123456789abcdef0"

    # positive controls: tag+tag, and non-tag+non-tag, both accepted (and match nothing here)
    two_tags = ssm.describe_instance_information(Filters=[
        {"Key": "tag:sim2real", "Values": [tok]},
        {"Key": "tag-key", "Values": ["sim2real"]}])["InstanceInformationList"]
    assert two_tags == [], two_tags
    ids_platform = ssm.describe_instance_information(Filters=[
        {"Key": "InstanceIds", "Values": [unknown]},
        {"Key": "PlatformTypes", "Values": ["Windows"]}])["InstanceInformationList"]
    assert ids_platform == [], ids_platform
    props_tags = ssm.describe_instance_properties(FiltersWithOperator=[
        {"Key": "tag:sim2real", "Values": [tok], "Operator": "Equal"},
        {"Key": "tag:fleet-role", "Values": ["windows-2022-full"], "Operator": "Equal"},
    ])["InstanceProperties"]
    assert props_tags == [], props_tags

    expected = "Cannot mix tag or inventory filter with any other filter."
    code, msg = _error(lambda: ssm.describe_instance_information(Filters=[
        {"Key": "tag:sim2real", "Values": [tok]},
        {"Key": "PlatformTypes", "Values": ["Windows"]}]))
    assert code == "ValidationException", (
        f"DescribeInstanceInformation must refuse tag + PlatformTypes with ValidationException, "
        f"got {code!r}"
    )
    assert msg == expected, f"DescribeInstanceInformation: expected {expected!r}, got {msg!r}"
    code, msg = _error(lambda: ssm.describe_instance_properties(FiltersWithOperator=[
        {"Key": "tag:sim2real", "Values": [tok], "Operator": "Equal"},
        {"Key": "PlatformTypes", "Values": ["Windows"], "Operator": "Equal"}]))
    assert code == "ValidationException", (
        f"DescribeInstanceProperties must refuse tag + PlatformTypes with ValidationException, "
        f"got {code!r}"
    )
    assert msg == expected, f"DescribeInstanceProperties: expected {expected!r}, got {msg!r}"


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
