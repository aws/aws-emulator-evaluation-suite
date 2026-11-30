"""get-random-password-exclude-characters-above-4096-characters-rejected."""
from __future__ import annotations

import string

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-random-password-exclude-characters-above-4096-characters-rejected"
GROUP = "generator-bounds"
SERVICES = ["secretsmanager"]


def _exclusion(length: int) -> str:
    return (string.digits * (length // len(string.digits) + 1))[:length]


def _rejected_with(call) -> tuple[str, str]:
    """The (code, message) pair a refused call carries; an accepted call fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was accepted where a refusal was expected: {answer!r}")


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """GetRandomPassword honours a 4096-character ExcludeCharacters list in what it generates and
    refuses a 4097-character list with a ValidationException.
    """
    sm = ctx.client("secretsmanager")
    at_limit = _exclusion(4096)
    past_limit = _exclusion(4097)

    generated = sm.get_random_password(
        PasswordLength=96, ExcludeCharacters=at_limit, RequireEachIncludedType=False
    )["RandomPassword"]
    assert len(generated) == 96, f"asked for 96 characters, got {len(generated)}"
    digits = sorted({c for c in generated if c in string.digits})
    assert not digits, f"excluded digits appeared in the password: {digits!r}"

    unrestricted = sm.get_random_password(PasswordLength=96, ExcludeCharacters="")
    assert len(unrestricted["RandomPassword"]) == 96, (
        f"an empty exclusion list gave {len(unrestricted['RandomPassword'])} characters"
    )

    code, message = _rejected_with(
        lambda: sm.get_random_password(
            PasswordLength=96, ExcludeCharacters=past_limit, RequireEachIncludedType=False
        )
    )
    assert code == "ValidationException", f"4097-character exclusion gave {code!r}: {message!r}"
    # The service echoes only the first 64 characters of an over-long value.
    expected = (
        f"1 validation error detected: Value '{past_limit[:64]} ...' at 'excludeCharacters' "
        "failed to satisfy constraint: Member must have length less than or equal to 4096"
    )
    assert message == expected, f"4097-character exclusion message was {message!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
