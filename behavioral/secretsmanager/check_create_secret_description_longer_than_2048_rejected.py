"""create-secret-description-longer-than-2048-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-secret-description-longer-than-2048-rejected"
GROUP = "description-bounds"
SERVICES = ["secretsmanager"]

_DESCRIPTION_MAX = 2048


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the named not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """The ``(code, message)`` ``fn`` is refused with; a success raises, quoting the answer."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _description(length: int) -> str:
    """A description of ``length`` characters, varied so a truncation is visible."""
    return ("sim2real description bound " * (length // 27 + 1))[:length]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """CreateSecret stores a 2048-character description intact and refuses 2049 characters
    without creating the secret; UpdateSecret refuses the same length and keeps the old text.
    """
    sm = ctx.client("secretsmanager")
    kept = ctx.unique_name("sim2real-desc-bound-")
    refused = ctx.unique_name("sim2real-desc-over-")
    at_limit = _description(_DESCRIPTION_MAX)
    over = _description(_DESCRIPTION_MAX + 1)
    tag = [{"Key": "sim2real", "Value": CHECK}]
    expected = (
        "ValidationException",
        f"1 validation error detected: Value '{over[:64]} ...' at 'description' failed to "
        "satisfy constraint: "
        f"Member must have length less than or equal to {_DESCRIPTION_MAX}",
    )

    arn = sm.create_secret(
        Name=kept, SecretString="description-bound-value", Description=at_limit, Tags=tag
    )["ARN"]
    ctx.on_cleanup(
        _teardown(
            lambda a=arn: sm.delete_secret(SecretId=a, ForceDeleteWithoutRecovery=True),
            "ResourceNotFoundException",
        )
    )
    stored = sm.describe_secret(SecretId=arn)["Description"]
    assert stored == at_limit, (
        f"a {_DESCRIPTION_MAX}-character description came back with {len(stored)} characters"
    )

    # Registered before the refused create, so a wrongly accepted secret is still removed.
    ctx.on_cleanup(
        _teardown(
            lambda n=refused: sm.delete_secret(SecretId=n, ForceDeleteWithoutRecovery=True),
            "ResourceNotFoundException",
        )
    )
    got = _refusal(
        lambda: sm.create_secret(
            Name=refused, SecretString="description-over-value", Description=over, Tags=tag
        )
    )
    assert got == expected, f"a {_DESCRIPTION_MAX + 1}-character description gave {got!r}"
    missing = _refusal(lambda: sm.describe_secret(SecretId=refused))
    assert missing == ("ResourceNotFoundException", "Secrets Manager can't find the specified secret."), (
        f"the refused create left a readable secret behind: describe gave {missing!r}"
    )

    got = _refusal(lambda: sm.update_secret(SecretId=arn, Description=over))
    assert got == expected, f"updating to a {_DESCRIPTION_MAX + 1}-character description gave {got!r}"
    after = sm.describe_secret(SecretId=arn)["Description"]
    assert after == at_limit, (
        f"the refused update changed the description to {len(after)} characters"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
