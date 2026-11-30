"""update-secret-version-stage-remove-from-version-id-outside-32-to-64-chars-rejected."""
from __future__ import annotations

import time
import uuid

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-secret-version-stage-remove-from-version-id-outside-32-to-64-chars-rejected"
GROUP = "validation"
SERVICES = ["secretsmanager"]

_LABEL = "canary"


def _refused(call):
    """``(code, message)`` of the refusal ``call`` raises; a success fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _holders(sm, secret_id: str, label: str) -> list[str]:
    """The version ids DescribeSecret lists as carrying ``label``."""
    stages = sm.describe_secret(SecretId=secret_id)["VersionIdsToStages"]
    return sorted(vid for vid, labels in stages.items() if label in labels)


def _converged(read, want, shown):
    """Re-read until ``read()`` equals ``want``: a label move reaches reads eventually."""
    for attempt in range(10):
        got = read()
        if got == want:
            return
        time.sleep(min(0.5 * 2 ** attempt, 8.0))
    raise AssertionError(f"{shown(got)} after 10 reads")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:data-plane",
      "dp:api", "plane:data", "plane:control")
def run(ctx) -> None:
    """UpdateSecretVersionStage refuses a RemoveFromVersionId of 31 or 65 characters and leaves the
    label where it was, while ids of exactly 32 and 64 characters move it and re-route the value
    that GetSecretValue serves for that label.
    """
    sm = ctx.client("secretsmanager")
    # The SDK enforces the 32-character floor itself; the service has to judge it here.
    raw = ctx.client("secretsmanager", config=Config(parameter_validation=False))
    name = ctx.unique_name("sim2real-smrmlen-")
    first_id = uuid.uuid4().hex
    second_id = uuid.uuid4().hex + uuid.uuid4().hex
    assert (len(first_id), len(second_id)) == (32, 64), (
        f"version ids must sit on the 32 and 64 bounds, got {len(first_id)} and {len(second_id)}"
    )

    arn = sm.create_secret(
        Name=name, SecretString="first-value", ClientRequestToken=first_id,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["ARN"]
    ctx.on_cleanup(_teardown(
        lambda: sm.delete_secret(SecretId=arn, ForceDeleteWithoutRecovery=True),
        "ResourceNotFoundException",
    ))
    put = sm.put_secret_value(SecretId=arn, SecretString="second-value", ClientRequestToken=second_id)
    assert put["VersionId"] == second_id, (
        f"PutSecretValue must adopt the 64-character token as its version id, got {len(put['VersionId'])} chars"
    )

    def labelled() -> str:
        return sm.get_secret_value(SecretId=arn, VersionStage=_LABEL)["SecretString"]

    sm.update_secret_version_stage(SecretId=arn, VersionStage=_LABEL, MoveToVersionId=first_id)
    _converged(labelled, "first-value", lambda v: f"the label attached to the first version served {v!r}")
    _converged(lambda: _holders(sm, arn, _LABEL), [first_id],
               lambda h: f"the attached label must sit on the first version alone, not {len(h)} version(s)")

    too_short = first_id[:31]
    code, message = _refused(lambda: raw.update_secret_version_stage(
        SecretId=arn, VersionStage=_LABEL, RemoveFromVersionId=too_short, MoveToVersionId=second_id))
    assert (code, message) == (
        "ValidationException",
        f"1 validation error detected: Value '{too_short}' at 'removeFromVersionId' failed to "
        "satisfy constraint: Member must have length greater than or equal to 32",
    ), f"a 31-character RemoveFromVersionId gave {code!r}: {message!r}"

    too_long = second_id + "0"
    code, message = _refused(lambda: raw.update_secret_version_stage(
        SecretId=arn, VersionStage=_LABEL, RemoveFromVersionId=too_long, MoveToVersionId=second_id))
    assert (code, message) == (
        "ValidationException",
        f"1 validation error detected: Value '{too_long[:64]} ...' at 'removeFromVersionId' "
        "failed to satisfy constraint: Member must have length less than or equal to 64",
    ), f"a 65-character RemoveFromVersionId gave {code!r}: {message!r}"

    holders = _holders(sm, arn, _LABEL)
    assert holders == [first_id], (
        f"after both refusals the label must still sit on the first version only; "
        f"it sits on {len(holders)} version(s), first version among them: {first_id in holders}"
    )
    served = labelled()
    assert served == "first-value", f"a refused move changed the labelled value to {served!r}"

    # Legal neighbours: exactly 32 characters, then exactly 64.
    sm.update_secret_version_stage(
        SecretId=arn, VersionStage=_LABEL, RemoveFromVersionId=first_id, MoveToVersionId=second_id)
    _converged(labelled, "second-value",
               lambda v: f"a 32-character RemoveFromVersionId left the label serving {v!r}")

    sm.update_secret_version_stage(
        SecretId=arn, VersionStage=_LABEL, RemoveFromVersionId=second_id, MoveToVersionId=first_id)
    _converged(labelled, "first-value",
               lambda v: f"a 64-character RemoveFromVersionId left the label serving {v!r}")
    _converged(lambda: _holders(sm, arn, _LABEL), [first_id],
               lambda h: f"the label must end on the first version alone; it sits on {len(h)} version(s)")
    current = sm.get_secret_value(SecretId=arn)["SecretString"]
    assert current == "second-value", f"moving a custom label must not move AWSCURRENT, got {current!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
