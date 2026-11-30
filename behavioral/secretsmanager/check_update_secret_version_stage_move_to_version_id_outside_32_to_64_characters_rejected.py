"""update-secret-version-stage-move-to-version-id-outside-32-to-64-characters-rejected."""
from __future__ import annotations

import uuid

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-secret-version-stage-move-to-version-id-outside-32-to-64-characters-rejected"
GROUP = "label-bounds"
SERVICES = ["secretsmanager"]

_LABEL = "PINNED"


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


def _label_holders(sm, name: str) -> list[str]:
    stages = sm.describe_secret(SecretId=name)["VersionIdsToStages"]
    return sorted(vid for vid, labels in stages.items() if _LABEL in labels)


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:control", "plane:data")
def run(ctx) -> None:
    """A staging label moves onto version ids of 64 and 32 characters and GetSecretValue follows it,
    while a MoveToVersionId of 65 or 31 characters is refused and the label stays where it was.
    """
    sm = ctx.client("secretsmanager")
    # Client-side length checks would stop the 31-character id before it reaches the service.
    unchecked = ctx.client("secretsmanager", config=Config(parameter_validation=False))
    name = ctx.unique_name("sim2real-stagelen-")
    long_id = (uuid.uuid4().hex + uuid.uuid4().hex)[:64]
    short_id = uuid.uuid4().hex

    sm.create_secret(
        Name=name,
        SecretString="value under the long id",
        ClientRequestToken=long_id,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_purge(sm, name))
    sm.put_secret_value(SecretId=name, SecretString="value under the short id",
                        ClientRequestToken=short_id)

    sm.update_secret_version_stage(SecretId=name, VersionStage=_LABEL, MoveToVersionId=long_id)
    pinned = sm.get_secret_value(SecretId=name, VersionStage=_LABEL)
    assert (pinned["VersionId"], pinned["SecretString"]) == (long_id, "value under the long id"), (
        f"the label on the 64-character id served {pinned['SecretString']!r}"
    )

    sm.update_secret_version_stage(
        SecretId=name, VersionStage=_LABEL, MoveToVersionId=short_id, RemoveFromVersionId=long_id
    )
    pinned = sm.get_secret_value(SecretId=name, VersionStage=_LABEL)
    assert (pinned["VersionId"], pinned["SecretString"]) == (short_id, "value under the short id"), (
        f"the label on the 32-character id served {pinned['SecretString']!r}"
    )

    too_long = long_id + "a"
    code, message = _rejected_with(
        lambda: sm.update_secret_version_stage(
            SecretId=name, VersionStage=_LABEL, MoveToVersionId=too_long,
            RemoveFromVersionId=short_id,
        )
    )
    assert code == "ValidationException", f"65-character MoveToVersionId gave {code!r}: {message!r}"
    # The service echoes only the first 64 characters of an over-long value.
    expected = (
        f"1 validation error detected: Value '{too_long[:64]} ...' at 'moveToVersionId' failed to "
        "satisfy constraint: Member must have length less than or equal to 64"
    )
    assert message == expected, f"65-character MoveToVersionId message was {message!r}"

    too_short = short_id[:31]
    code, message = _rejected_with(
        lambda: unchecked.update_secret_version_stage(
            SecretId=name, VersionStage=_LABEL, MoveToVersionId=too_short,
            RemoveFromVersionId=short_id,
        )
    )
    assert code == "ValidationException", f"31-character MoveToVersionId gave {code!r}: {message!r}"
    expected = (
        f"1 validation error detected: Value '{too_short}' at 'moveToVersionId' failed to "
        "satisfy constraint: Member must have length greater than or equal to 32"
    )
    assert message == expected, f"31-character MoveToVersionId message was {message!r}"

    holders = _label_holders(sm, name)
    assert holders == [short_id], (
        f"after the refusals the label sits on {len(holders)} version(s), expected only the 32-character id"
    )
    pinned = sm.get_secret_value(SecretId=name, VersionStage=_LABEL)
    assert pinned["SecretString"] == "value under the short id", (
        f"the label served {pinned['SecretString']!r} after the refusals"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
