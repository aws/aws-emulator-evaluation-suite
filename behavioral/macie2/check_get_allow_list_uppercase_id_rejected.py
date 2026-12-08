"""get-allow-list-uppercase-id-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-allow-list-uppercase-id-rejected"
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
    """An allow list id is 22 lowercase letters or digits: the uppercase form of a never-created id
    fails the pattern, while the lowercase id itself passes validation and is still refused.

    Reference: https://docs.aws.amazon.com/macie/latest/APIReference/allow-lists-id.html
    """
    macie = ctx.client("macie2")
    unknown_id = "abcdefghij0123456789zz"  # well-formed; Macie mints random ids, so none is ever this
    shouted = unknown_id.upper()

    # Legal neighbour: a well-formed id that names no allow list is refused, but not for its form.
    code, message = _refusal(lambda: macie.get_allow_list(id=unknown_id))
    assert code != "ValidationException", (
        f"a well-formed 22-character id failed validation: {(code, message)!r}"
    )

    got = _refusal(lambda: macie.get_allow_list(id=shouted))
    want = (
        "ValidationException",
        f"1 validation error detected: Value '{shouted}' at 'id' failed to satisfy constraint: "
        "Member must satisfy regular expression pattern: [a-z0-9]{22}",
    )
    assert got == want, f"the uppercase id answered {got!r}, expected {want!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
