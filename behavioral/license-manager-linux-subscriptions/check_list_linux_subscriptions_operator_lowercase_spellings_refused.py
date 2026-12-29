"""list-linux-subscriptions-operator-lowercase-spellings-refused."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-linux-subscriptions-operator-lowercase-spellings-refused"
GROUP = "error-semantics"
SERVICES = ["license-manager-linux-subscriptions"]

_ENUM = "[NotEqual, Equal, Contains]"
_SPELLINGS = (("contains", "Contains"), ("equals", "Equal"), ("Notequal", "NotEqual"))
_PAGE_OUT_OF_RANGE = 101


def _refusal(call):
    """(code, message) of the ClientError ``call`` raises; a call that succeeds fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the request was expected to be refused but returned {answer!r}")


def _listing(lls, operator):
    return lambda: lls.list_linux_subscriptions(
        MaxResults=_PAGE_OUT_OF_RANGE,
        Filters=[{"Name": "SubscriptionName", "Operator": operator, "Values": ["Red Hat"]}],
    )


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """ListLinuxSubscriptions takes only the operators Equal, NotEqual and Contains: the spellings
    contains, equals and Notequal are refused as outside that enum, and each one's canonical form
    passes filter validation, leaving only the out-of-range MaxResults to refuse."""
    lls = ctx.client("license-manager-linux-subscriptions")
    want_page = (
        "ValidationException",
        f"Invalid value for MaxResults: {_PAGE_OUT_OF_RANGE}, valid values are between 25 and 100",
    )

    for spelled, canonical in _SPELLINGS:
        control = _refusal(_listing(lls, canonical))
        assert control == want_page, (
            f"operator {canonical} should pass filter validation: expected {want_page!r}, "
            f"got {control!r}"
        )

        refused = _refusal(_listing(lls, spelled))
        want_enum = (
            "ValidationException",
            f"1 validation error detected: Value '{spelled}' at 'filters.1.member.operator' failed "
            f"to satisfy constraint: Member must satisfy enum value set: {_ENUM}",
        )
        assert refused == want_enum, (
            f"operator {spelled!r}: expected {want_enum!r}, got {refused!r}"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
