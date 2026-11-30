"""put-secret-value-malformed-rotation-token-rejected-and-value-unchanged."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "put-secret-value-malformed-rotation-token-rejected-and-value-unchanged"
GROUP = "rotation-token"
SERVICES = ["secretsmanager"]

_FIRST_VERSION = "5d2c8e10-7b3a-4f61-9c0e-2a4b6d8f0a11"
_ACCEPTED_VERSION = "8e41a7c2-0d93-4b5e-a6f8-3c7d9e1b2f40"
_BAD_CHAR_VERSION = "b07f3d58-2e19-4c6a-8d4b-91e0a5c7f362"
_BAD_FORMAT_VERSION = "c3a9e6f1-5b28-4d07-9e1c-6f4a2b8d0e95"

# Letters, digits and hyphens only, at the 36-character minimum.
_LEGAL_TOKEN = "f19c42d7-6a0b-4e83-B5d2-7c18e9a04f6d"
# The same token with one hyphen swapped for an underscore, outside the member pattern.
_BAD_CHAR_TOKEN = "f19c42d7_6a0b-4e83-B5d2-7c18e9a04f6d"
# Within the declared 36..256 length and pattern, refused by the service's own format check.
_LONG_TOKEN = "k" * 255 + "-"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; an unexpected success raises too."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _value(sm, secret_id: str, **selector) -> str:
    return sm.get_secret_value(SecretId=secret_id, **selector)["SecretString"]


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A PutSecretValue refused for its RotationToken, by pattern or by the service's format
    check, stores no value: AWSCURRENT keeps the value written with a well-formed token.
    """
    sm = ctx.client("secretsmanager")
    name = ctx.unique_name("sim2real-behav-rtok-")

    created = sm.create_secret(
        Name=name, SecretString="value-at-create", ClientRequestToken=_FIRST_VERSION,
        Description="sim2real rotation token check", Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    arn = created["ARN"]
    ctx.on_cleanup(_teardown(
        lambda: sm.delete_secret(SecretId=arn, ForceDeleteWithoutRecovery=True),
        "ResourceNotFoundException",
    ))

    accepted = sm.put_secret_value(
        SecretId=arn, SecretString="value-with-legal-token",
        ClientRequestToken=_ACCEPTED_VERSION, RotationToken=_LEGAL_TOKEN,
    )
    assert accepted["VersionId"] == _ACCEPTED_VERSION, (
        f"the accepted write created version {accepted['VersionId']!r}, not {_ACCEPTED_VERSION!r}"
    )
    current = _value(sm, arn)
    assert current == "value-with-legal-token", (
        f"AWSCURRENT after the accepted write reads {current!r}, not 'value-with-legal-token'"
    )

    code, msg = _refusal(lambda: sm.put_secret_value(
        SecretId=arn, SecretString="value-with-bad-character",
        ClientRequestToken=_BAD_CHAR_VERSION, RotationToken=_BAD_CHAR_TOKEN,
    ))
    assert code == "ValidationException", f"an underscore in RotationToken gave {code!r}: {msg!r}"
    want = ("1 validation error detected: Value at 'rotationToken' failed to satisfy constraint: "
            "Member must satisfy regular expression pattern: ^[a-zA-Z0-9\\-]+$")
    assert msg == want, f"pattern refusal message was {msg!r}, expected {want!r}"

    code, msg = _refusal(lambda: sm.put_secret_value(
        SecretId=arn, SecretString="value-with-long-token",
        ClientRequestToken=_BAD_FORMAT_VERSION, RotationToken=_LONG_TOKEN,
    ))
    assert code == "InvalidParameterException", (
        f"a 256-character RotationToken gave {code!r}: {msg!r}"
    )
    assert msg == "Invalid rotation token value format.", f"format refusal message was {msg!r}"

    current = _value(sm, arn)
    assert current == "value-with-legal-token", (
        f"AWSCURRENT after two refused writes reads {current!r}, not 'value-with-legal-token'"
    )
    previous = _value(sm, arn, VersionStage="AWSPREVIOUS")
    assert previous == "value-at-create", f"AWSPREVIOUS reads {previous!r}, not 'value-at-create'"

    stages = sm.describe_secret(SecretId=arn)["VersionIdsToStages"]
    assert stages == {_FIRST_VERSION: ["AWSPREVIOUS"], _ACCEPTED_VERSION: ["AWSCURRENT"]}, (
        f"versions after the refusals are {stages!r}; a refused write must add none"
    )

    for refused in (_BAD_CHAR_VERSION, _BAD_FORMAT_VERSION):
        code, msg = _refusal(lambda vid=refused: sm.get_secret_value(SecretId=arn, VersionId=vid))
        assert code == "ResourceNotFoundException", (
            f"reading refused version {refused!r} gave {code!r}: {msg!r}"
        )
        want = f"Secrets Manager can't find the specified secret value for VersionId: {refused}"
        assert msg == want, f"missing-version message was {msg!r}, expected {want!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
