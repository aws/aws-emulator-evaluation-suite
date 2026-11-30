"""w22n-instance-information-max-results-above-fifty-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "w22n-instance-information-max-results-above-fifty-rejected"
GROUP = "managed-node-filter-validation"
SERVICES = ["ssm"]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """DescribeInstanceInformation refuses `MaxResults=51` with the exact ValidationException
    message, while `MaxResults=50` and the minimum `MaxResults=5` succeed and never return more
    records than asked for.
    """
    ssm = ctx.client("ssm")
    for size in (5, 50):
        page = ssm.describe_instance_information(MaxResults=size)
        assert len(page["InstanceInformationList"]) <= size, (
            f"MaxResults={size} returned {len(page['InstanceInformationList'])} records"
        )
    err = _client_error(lambda: ssm.describe_instance_information(MaxResults=51))
    assert err == (
        "ValidationException",
        "1 validation error detected: Value at 'maxResults' failed to satisfy constraint: "
        "Member must have value less than or equal to 50",
    ), err


def _client_error(fn) -> tuple[str, str]:
    """Call fn() and return its (code, message); an unexpected success raises, so an emulator
    accepting a call real AWS refuses never reads as a mere code mismatch."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response.get("Error", {})
        return err.get("Code", ""), err.get("Message", "")
    raise AssertionError(f"real AWS refuses this call, but it SUCCEEDED and returned {result!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
