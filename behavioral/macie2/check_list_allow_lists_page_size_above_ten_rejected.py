"""list-allow-lists-page-size-above-ten-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-allow-lists-page-size-above-ten-rejected"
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
    """ListAllowLists caps a page at 10 items: maxResults 11 is a ValidationException,
    while maxResults 10 clears input validation whether or not Macie is enabled.

    Reference: https://docs.aws.amazon.com/macie/latest/APIReference/allow-lists.html
    """
    macie = ctx.client("macie2")

    # Legal neighbour at the bound: success, or a refusal that is not about the input.
    try:
        page = macie.list_allow_lists(maxResults=10)
    except ClientError as exc:
        code = exc.response["Error"]["Code"]
        assert code != "ValidationException", (
            f"maxResults=10 failed input validation: {exc.response['Error']!r}"
        )
    else:
        assert len(page["allowLists"]) <= 10, (
            f"a page asked for 10 items held {len(page['allowLists'])}"
        )

    got = _refusal(lambda: macie.list_allow_lists(maxResults=11))
    want = (
        "ValidationException",
        "1 validation error detected: Value '11' at 'maxResults' failed to satisfy constraint: "
        "Member must have value less than or equal to 10",
    )
    assert got == want, f"maxResults=11 answered {got!r}, expected {want!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
