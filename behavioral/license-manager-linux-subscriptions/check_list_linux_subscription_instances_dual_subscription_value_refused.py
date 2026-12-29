"""list-linux-subscription-instances-dual-subscription-value-refused."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-linux-subscription-instances-dual-subscription-value-refused"
GROUP = "error-semantics"
SERVICES = ["license-manager-linux-subscriptions"]

_PAGE_OUT_OF_RANGE = 101


def _refusal(call):
    """(code, message) of the ClientError ``call`` raises; a call that succeeds fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the request was expected to be refused but returned {answer!r}")


def _dual(lls, value, *extra):
    filters = [*extra, {"Name": "DualSubscription", "Operator": "Equal", "Values": [value]}]
    return lambda: lls.list_linux_subscription_instances(
        MaxResults=_PAGE_OUT_OF_RANGE, Filters=filters
    )


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """ListLinuxSubscriptionInstances validates a DualSubscription filter's value: true and false
    pass, leaving only the out-of-range MaxResults to refuse, while a non-boolean value is refused
    ahead of MaxResults, also beside a valid Region filter."""
    lls = ctx.client("license-manager-linux-subscriptions")
    want_page = ("ValidationException", f"Invalid value for maximum results: {_PAGE_OUT_OF_RANGE}")
    want_value = ("ValidationException", "Invalid Filter value for this field")
    region = {"Name": "Region", "Operator": "Contains", "Values": [ctx.region]}

    for value in ("true", "false"):
        got = _refusal(_dual(lls, value))
        assert got == want_page, (
            f"DualSubscription value {value!r} should pass filter validation: expected "
            f"{want_page!r}, got {got!r}"
        )

    got = _refusal(_dual(lls, "sometimes"))
    assert got == want_value, f"DualSubscription value 'sometimes': expected {want_value!r}, got {got!r}"

    got = _refusal(_dual(lls, "sometimes", region))
    assert got == want_value, (
        f"DualSubscription value 'sometimes' after a Region filter: expected {want_value!r}, "
        f"got {got!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
