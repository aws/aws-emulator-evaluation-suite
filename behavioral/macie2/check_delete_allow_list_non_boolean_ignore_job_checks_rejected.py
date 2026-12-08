"""delete-allow-list-non-boolean-ignore-job-checks-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "delete-allow-list-non-boolean-ignore-job-checks-rejected"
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
    """DeleteAllowList reads ignoreJobChecks as a Boolean: 'sometimes' is a ValidationException,
    while 'true' on the same never-created id passes validation and is refused for another reason.

    Reference: https://docs.aws.amazon.com/macie/latest/APIReference/allow-lists-id.html
    """
    macie = ctx.client("macie2")
    unknown_id = "zyxwvutsrq9876543210aa"  # well-formed; Macie mints random ids, so none is ever this

    # Legal neighbour: the documented value on an id that names no allow list.
    code, message = _refusal(lambda: macie.delete_allow_list(id=unknown_id, ignoreJobChecks="true"))
    assert code != "ValidationException", (
        f"ignoreJobChecks='true' failed validation: {(code, message)!r}"
    )

    got = _refusal(lambda: macie.delete_allow_list(id=unknown_id, ignoreJobChecks="sometimes"))
    want = ("ValidationException", "'sometimes' can not be converted to Boolean")
    assert got == want, f"ignoreJobChecks='sometimes' answered {got!r}, expected {want!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
