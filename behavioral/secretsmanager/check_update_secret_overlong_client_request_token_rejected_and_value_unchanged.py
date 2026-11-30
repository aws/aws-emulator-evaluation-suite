"""update-secret-overlong-client-request-token-rejected-and-value-unchanged."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-secret-overlong-client-request-token-rejected-and-value-unchanged"
GROUP = "client-request-token"
SERVICES = ["secretsmanager"]

_FIRST_VERSION = "2f6b9d14-8c3e-4a75-b1d0-e7a4c92f5b38"
# The 64-character maximum, then one character over it.
_AT_MAX = "Qm7" * 21 + "x"
_OVER_MAX = "Z4" * 32 + "w"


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


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """UpdateSecret takes a 64-character ClientRequestToken as the new version's id, readable by
    it, and refuses a 65-character one without storing its value.
    """
    sm = ctx.client("secretsmanager")
    name = ctx.unique_name("sim2real-behav-crtok-")

    created = sm.create_secret(
        Name=name, SecretString="first-value", ClientRequestToken=_FIRST_VERSION,
        Description="sim2real client request token check",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    arn = created["ARN"]
    ctx.on_cleanup(_teardown(
        lambda: sm.delete_secret(SecretId=arn, ForceDeleteWithoutRecovery=True),
        "ResourceNotFoundException",
    ))

    updated = sm.update_secret(SecretId=arn, SecretString="second-value", ClientRequestToken=_AT_MAX)
    assert updated["VersionId"] == _AT_MAX, (
        f"a 64-character token produced version {updated['VersionId']!r}, not the token itself"
    )
    by_id = sm.get_secret_value(SecretId=arn, VersionId=_AT_MAX)
    assert by_id["SecretString"] == "second-value", (
        f"reading the 64-character version id returned {by_id['SecretString']!r}"
    )
    assert by_id["VersionStages"] == ["AWSCURRENT"], (
        f"the new version carries stages {by_id['VersionStages']!r}, not ['AWSCURRENT']"
    )

    code, msg = _refusal(lambda: sm.update_secret(
        SecretId=arn, SecretString="third-value", ClientRequestToken=_OVER_MAX,
    ))
    assert code == "ValidationException", f"a 65-character token gave {code!r}: {msg!r}"
    # The service echoes the first 64 characters of an over-long value, then " ...".
    want = (f"1 validation error detected: Value '{_OVER_MAX[:64]} ...' at 'clientRequestToken' "
            "failed to satisfy constraint: Member must have length less than or equal to 64")
    assert msg == want, f"length refusal message was {msg!r}, expected {want!r}"

    current = sm.get_secret_value(SecretId=arn)
    assert current["SecretString"] == "second-value", (
        f"AWSCURRENT after the refused update reads {current['SecretString']!r}, not 'second-value'"
    )
    assert current["VersionId"] == _AT_MAX, (
        f"AWSCURRENT moved to {current['VersionId']!r} although the update was refused"
    )
    stages = sm.describe_secret(SecretId=arn)["VersionIdsToStages"]
    assert stages == {_FIRST_VERSION: ["AWSPREVIOUS"], _AT_MAX: ["AWSCURRENT"]}, (
        f"versions after the refusal are {stages!r}; the refused update must add none"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
