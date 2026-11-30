"""w22n-platform-name-filter-key-rejected-so-the-2022-conjunct-is-client-side."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "w22n-platform-name-filter-key-rejected-so-the-2022-conjunct-is-client-side"
GROUP = "managed-node-filter-validation"
SERVICES = ["ssm"]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """DescribeInstanceInformation has no `PlatformName` filter key: it is refused with
    ValidationException naming the key, while `PlatformTypes` is accepted. An out-of-range
    `MaxResults` on the same call masks the filter-key problem, naming only itself.
    """
    ssm = ctx.client("ssm")
    ok = ssm.describe_instance_information(
        Filters=[{"Key": "PlatformTypes", "Values": ["Windows"]}])["InstanceInformationList"]
    assert {i.get("PlatformType") for i in ok} <= {"Windows"}, ok
    expected = "PlatformName filter Key is invalid."
    code, msg = _error(lambda: ssm.describe_instance_information(
        Filters=[{"Key": "PlatformName", "Values": ["Microsoft Windows Server 2022 Datacenter"]}]))
    assert code == "ValidationException", (
        f"a PlatformName filter key must be refused with ValidationException, got {code!r}"
    )
    assert msg == expected, f"expected {expected!r}, got {msg!r}"

    # the page-size bound is validated ahead of the filter key: a call that is wrong both ways
    # names only MaxResults, so fixing that first is what actually surfaces the key problem.
    maxresults_msg = (
        "1 validation error detected: Value at 'maxResults' failed to satisfy constraint: "
        "Member must have value less than or equal to 50"
    )
    code, msg = _error(lambda: ssm.describe_instance_information(
        Filters=[{"Key": "PlatformName", "Values": ["Microsoft Windows Server 2022 Datacenter"]}],
        MaxResults=51))
    assert code == "ValidationException", (
        f"PlatformName alongside an out-of-range MaxResults must still be refused with "
        f"ValidationException, got {code!r}"
    )
    assert msg == maxresults_msg, (
        f"MaxResults must be validated ahead of the filter key, masking it, got {msg!r}"
    )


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
