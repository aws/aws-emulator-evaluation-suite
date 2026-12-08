"""list-automated-discovery-accounts-non-numeric-account-id-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-automated-discovery-accounts-non-numeric-account-id-rejected"
GROUP = "validation"
SERVICES = ["macie2"]


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) a refused call raises; a call that succeeds fails the check."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, but the call returned {result!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Each accountIds entry must be 12 digits: a 12-character id ending in a letter
    is a ValidationException, while the caller's own id clears input validation.

    Reference: https://docs.aws.amazon.com/macie/latest/APIReference/automated-discovery-accounts.html
    """
    macie = ctx.client("macie2")
    caller = ctx.client("sts").get_caller_identity()["Account"]
    assert len(caller) == 12 and caller.isdigit(), f"caller account has shape {len(caller)} chars"
    lettered = "11112222333x"  # documentation placeholder with its last digit made a letter

    # Legal neighbour: success, or a refusal that is not about the input.
    try:
        listed = macie.list_automated_discovery_accounts(accountIds=[caller])
    except ClientError as exc:
        code = exc.response["Error"]["Code"]
        assert code != "ValidationException", (
            f"a 12-digit account id failed validation: code {code!r}"
        )
    else:
        assert all(item["accountId"] == caller for item in listed["items"]), (
            f"a listing filtered to the caller returned {len(listed['items'])} items, not all its own"
        )

    code, message = _refusal(lambda: macie.list_automated_discovery_accounts(accountIds=[lettered]))
    want_message = (
        f"1 validation error detected: Value '[{lettered}]' at 'accountIds' failed to satisfy "
        "constraint: Member must satisfy constraint: [Member must have length less than or "
        "equal to 12, Member must have length greater than or equal to 12, Member must satisfy "
        "regular expression pattern: [0-9]*]"
    )
    assert code == "ValidationException", f"a lettered account id answered code {code!r}"
    assert message == want_message, (
        f"a lettered account id answered {message!r}, expected {want_message!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
