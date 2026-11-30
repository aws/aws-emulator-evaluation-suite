"""create-secret-tag-value-above-256-characters-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-secret-tag-value-above-256-characters-rejected"
GROUP = "tag-bounds"
SERVICES = ["secretsmanager"]

_FILLER = "tagvalue-0123456789-"


def _text(length: int) -> str:
    return (_FILLER * (length // len(_FILLER) + 1))[:length]


def _purge(sm, secret_id: str):
    """Cleanup that force-deletes one secret; only a missing secret counts as already gone."""

    def purge() -> None:
        try:
            sm.delete_secret(SecretId=secret_id, ForceDeleteWithoutRecovery=True)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise

    return purge


def _rejected_with(call) -> tuple[str, str]:
    """The (code, message) pair a refused call carries; an accepted call fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was accepted where a refusal was expected: {answer!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """CreateSecret stores tag values of 0 and 256 characters verbatim and refuses a 257-character
    value with a ValidationException, leaving no secret behind under the refused name.
    """
    sm = ctx.client("secretsmanager")
    kept = ctx.unique_name("sim2real-tagval-ok-")
    refused = ctx.unique_name("sim2real-tagval-no-")
    longest = _text(256)
    too_long = _text(257)

    sm.create_secret(
        Name=kept,
        SecretString="tag bound control",
        Tags=[
            {"Key": "sim2real", "Value": CHECK},
            {"Key": "at-max", "Value": longest},
            {"Key": "at-min", "Value": ""},
        ],
    )
    ctx.on_cleanup(_purge(sm, kept))

    stored = {t["Key"]: t["Value"] for t in sm.describe_secret(SecretId=kept)["Tags"]}
    assert stored.get("at-max") == longest, (
        f"256-character tag value came back as {len(stored.get('at-max') or '')} characters: "
        f"{stored.get('at-max')!r}"
    )
    assert stored.get("at-min") == "", f"empty tag value came back as {stored.get('at-min')!r}"

    # Registered before the refused create, so a target that accepts it still loses the secret.
    ctx.on_cleanup(_purge(sm, refused))
    code, message = _rejected_with(
        lambda: sm.create_secret(
            Name=refused,
            SecretString="tag bound probe",
            Tags=[{"Key": "sim2real", "Value": CHECK}, {"Key": "past-max", "Value": too_long}],
        )
    )
    assert code == "ValidationException", f"257-character tag value gave {code!r}: {message!r}"
    # The service echoes only the first 64 characters of an over-long value.
    expected = (
        f"1 validation error detected: Value '{too_long[:64]} ...' at 'tags.2.member.value' failed to "
        "satisfy constraint: Member must have length less than or equal to 256"
    )
    assert message == expected, f"257-character tag value message was {message!r}"

    code, message = _rejected_with(lambda: sm.describe_secret(SecretId=refused))
    assert (code, message) == (
        "ResourceNotFoundException",
        "Secrets Manager can't find the specified secret.",
    ), f"the refused create left a readable secret behind: {code!r} {message!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
