"""list-linux-subscriptions-filter-name-subscription-refused."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-linux-subscriptions-filter-name-subscription-refused"
GROUP = "error-semantics"
SERVICES = ["license-manager-linux-subscriptions"]

_OPERATORS = ("Equal", "NotEqual", "Contains")
_PAGE_OUT_OF_RANGE = 101


def _refusal(call):
    """(code, message) of the ClientError ``call`` raises; a call that succeeds fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the request was expected to be refused but returned {answer!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """ListLinuxSubscriptions refuses the filter name Subscription under every operator, while the
    name SubscriptionName passes filter validation and the request is refused only for its
    out-of-range MaxResults, which filter-name validation would otherwise pre-empt."""
    lls = ctx.client("license-manager-linux-subscriptions")

    for operator in _OPERATORS:
        accepted = _refusal(
            lambda op=operator: lls.list_linux_subscriptions(
                MaxResults=_PAGE_OUT_OF_RANGE,
                Filters=[{"Name": "SubscriptionName", "Operator": op, "Values": ["RHEL"]}],
            )
        )
        want_page = (
            "ValidationException",
            f"Invalid value for MaxResults: {_PAGE_OUT_OF_RANGE}, valid values are between 25 and 100",
        )
        assert accepted == want_page, (
            f"filter SubscriptionName with {operator} should pass filter validation and be refused "
            f"only for MaxResults: expected {want_page!r}, got {accepted!r}"
        )

        refused = _refusal(
            lambda op=operator: lls.list_linux_subscriptions(
                MaxResults=_PAGE_OUT_OF_RANGE,
                Filters=[{"Name": "Subscription", "Operator": op, "Values": ["RHEL"]}],
            )
        )
        want_name = ("ValidationException", "Invalid Filter name Subscription")
        assert refused == want_name, (
            f"filter name Subscription with {operator}: expected {want_name!r}, got {refused!r}"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
