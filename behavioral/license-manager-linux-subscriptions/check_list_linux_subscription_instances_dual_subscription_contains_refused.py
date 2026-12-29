"""list-linux-subscription-instances-dual-subscription-contains-refused."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-linux-subscription-instances-dual-subscription-contains-refused"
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


def _listing(lls, name, operator, value):
    return lambda: lls.list_linux_subscription_instances(
        MaxResults=_PAGE_OUT_OF_RANGE,
        Filters=[{"Name": name, "Operator": operator, "Values": [value]}],
    )


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """ListLinuxSubscriptionInstances refuses the Contains operator on the boolean DualSubscription
    filter, which takes Equal and NotEqual, while Contains on the Region filter passes filter
    validation and leaves only the out-of-range MaxResults to refuse."""
    lls = ctx.client("license-manager-linux-subscriptions")
    want_page = ("ValidationException", f"Invalid value for maximum results: {_PAGE_OUT_OF_RANGE}")

    for operator in ("Equal", "NotEqual"):
        got = _refusal(_listing(lls, "DualSubscription", operator, "true"))
        assert got == want_page, (
            f"DualSubscription with {operator} should pass filter validation: expected "
            f"{want_page!r}, got {got!r}"
        )

    got = _refusal(_listing(lls, "Region", "Contains", ctx.region))
    assert got == want_page, (
        f"Region with Contains should pass filter validation: expected {want_page!r}, got {got!r}"
    )

    got = _refusal(_listing(lls, "DualSubscription", "Contains", "true"))
    want_operator = ("ValidationException", "Invalid Filter operator Contains")
    assert got == want_operator, (
        f"DualSubscription with Contains: expected {want_operator!r}, got {got!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
