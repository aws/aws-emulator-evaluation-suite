"""update-secret-version-stage-move-to-version-id-outside-32-to-64-chars-rejected."""
from __future__ import annotations

import time
import uuid

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-secret-version-stage-move-to-version-id-outside-32-to-64-chars-rejected"
GROUP = "validation"
SERVICES = ["secretsmanager"]

_STAGE = "blue"


def _denial(call):
    """What ``call`` is refused with, as ``(code, message)``; an accepted call raises."""
    try:
        out = call()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err["Message"]
    raise AssertionError(f"the call should have been refused, it returned {out!r}")


def _cleanup(undo, *missing: str):
    def go() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in missing:
                raise

    return go


def _settles(read, want, explain):
    """Bounded re-reads until ``read()`` returns ``want``; staging-label moves reach reads late."""
    for attempt in range(10):
        got = read()
        if got == want:
            return
        time.sleep(min(0.5 * 2 ** attempt, 8.0))
    raise AssertionError(explain(got))


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:data-plane",
      "dp:api", "plane:data", "plane:control")
def run(ctx) -> None:
    """Attaching a new staging label refuses a MoveToVersionId of 31 or 65 characters and the label
    stays unserved, while ids of exactly 32 and 64 characters attach it to the version they name.
    """
    sm = ctx.client("secretsmanager")
    # The SDK refuses short ids before sending; this client lets the service decide.
    unchecked = ctx.client("secretsmanager", config=Config(parameter_validation=False))
    name = ctx.unique_name("sim2real-smmvlen-")
    long_id = uuid.uuid4().hex * 2
    short_id = uuid.uuid4().hex
    assert (len(long_id), len(short_id)) == (64, 32), "test setup: version ids must be 64 and 32 chars"

    arn = sm.create_secret(
        Name=name, SecretString="value-long", ClientRequestToken=long_id,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["ARN"]
    ctx.on_cleanup(_cleanup(
        lambda: sm.delete_secret(SecretId=arn, ForceDeleteWithoutRecovery=True),
        "ResourceNotFoundException",
    ))
    sm.put_secret_value(SecretId=arn, SecretString="value-short", ClientRequestToken=short_id)

    unserved = (
        "ResourceNotFoundException",
        f"Secrets Manager can't find the specified secret value for staging label: {_STAGE}",
    )
    got = _denial(lambda: sm.get_secret_value(SecretId=arn, VersionStage=_STAGE))
    assert got == unserved, f"a label attached nowhere must not be served, got {got!r}"

    below = short_id[:31]
    got = _denial(lambda: unchecked.update_secret_version_stage(
        SecretId=arn, VersionStage=_STAGE, MoveToVersionId=below))
    assert got == (
        "ValidationException",
        f"1 validation error detected: Value '{below}' at 'moveToVersionId' failed to satisfy "
        "constraint: Member must have length greater than or equal to 32",
    ), f"a 31-character MoveToVersionId gave {got!r}"

    above = long_id + "f"
    got = _denial(lambda: unchecked.update_secret_version_stage(
        SecretId=arn, VersionStage=_STAGE, MoveToVersionId=above))
    assert got == (
        "ValidationException",
        f"1 validation error detected: Value '{above[:64]} ...' at 'moveToVersionId' failed to "
        "satisfy constraint: Member must have length less than or equal to 64",
    ), f"a 65-character MoveToVersionId gave {got!r}"

    stages = sm.describe_secret(SecretId=arn)["VersionIdsToStages"]
    carrying = [vid for vid, labels in stages.items() if _STAGE in labels]
    assert carrying == [], f"refused attaches left the label on {len(carrying)} version(s)"
    got = _denial(lambda: sm.get_secret_value(SecretId=arn, VersionStage=_STAGE))
    assert got == unserved, f"after the refusals the label must still be unserved, got {got!r}"

    # Legal neighbours: a 32-character id attaches the label, a 64-character one takes it over.
    def served() -> str:
        return sm.get_secret_value(SecretId=arn, VersionStage=_STAGE)["SecretString"]

    sm.update_secret_version_stage(SecretId=arn, VersionStage=_STAGE, MoveToVersionId=short_id)
    _settles(served, "value-short", lambda v: f"a 32-character MoveToVersionId served {v!r} for the label")

    sm.update_secret_version_stage(
        SecretId=arn, VersionStage=_STAGE, RemoveFromVersionId=short_id, MoveToVersionId=long_id)
    _settles(served, "value-long", lambda v: f"a 64-character MoveToVersionId served {v!r} for the label")

    def stage_sets() -> tuple:
        stages = sm.describe_secret(SecretId=arn)["VersionIdsToStages"]
        return sorted(stages.get(long_id, [])), sorted(stages.get(short_id, []))

    _settles(stage_sets, (["AWSPREVIOUS", _STAGE], ["AWSCURRENT"]), lambda got: (
        f"the 64-character version must carry AWSPREVIOUS and the label and the 32-character one "
        f"only AWSCURRENT; got {got!r}"
    ))


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
