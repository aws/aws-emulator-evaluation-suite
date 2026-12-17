"""batch-get-secret-value-follows-awscurrent-when-the-label-moves-back."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "batch-get-secret-value-follows-awscurrent-when-the-label-moves-back"
GROUP = "batch-retrieval"
SERVICES = ["secretsmanager"]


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


def _entry(answer, name: str) -> dict:
    hits = [v for v in answer["SecretValues"] if v["Name"] == name]
    assert len(hits) == 1, f"expected one served entry for {name!r}, got {answer['SecretValues']!r}"
    return hits[0]


def _batch_serving(sm, ids: list[str], name: str, version_id: str, budget_s: float = 60.0) -> dict:
    """The first batch answer serving ``version_id`` for ``name``: a label move may lag the read."""
    deadline = time.monotonic() + budget_s
    while True:
        answer = sm.batch_get_secret_value(SecretIdList=ids)
        served = answer["SecretValues"]
        if len(served) == len(ids) and any(
            v["Name"] == name and v["VersionId"] == version_id for v in served
        ):
            return answer
        if time.monotonic() > deadline:
            raise AssertionError(
                f"{name!r} was never served at the expected version within {budget_s}s; "
                f"last served {[(v['Name'], v['VersionId']) for v in answer['SecretValues']]!r}"
            )
        time.sleep(1)


def _previous_version(sm, name: str, version_id: str, budget_s: float = 60.0) -> dict:
    """The AWSPREVIOUS read once it names ``version_id``, the version AWSCURRENT left."""
    deadline = time.monotonic() + budget_s
    while True:
        answer = sm.get_secret_value(SecretId=name, VersionStage="AWSPREVIOUS")
        if answer["VersionId"] == version_id or time.monotonic() > deadline:
            return answer
        time.sleep(1)


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A batch read serves whichever version holds AWSCURRENT: after a new value is put and the
    label is moved back to the first version, the batch serves the first value again.

    Reference: https://docs.aws.amazon.com/secretsmanager/latest/userguide/whats-in-a-secret.html
    """
    sm = ctx.client("secretsmanager")
    name = ctx.unique_name("sim2real-bgsv-revert-")
    steady = ctx.unique_name("sim2real-bgsv-steady-")
    tag = [{"Key": "sim2real", "Value": CHECK}]

    first = sm.create_secret(Name=name, SecretString="generation-one", Tags=tag)
    ctx.on_cleanup(_teardown(
        lambda arn=first["ARN"]: sm.delete_secret(SecretId=arn, ForceDeleteWithoutRecovery=True),
        "ResourceNotFoundException",
    ))
    fixed = sm.create_secret(Name=steady, SecretString="unchanged", Tags=tag)
    ctx.on_cleanup(_teardown(
        lambda arn=fixed["ARN"]: sm.delete_secret(SecretId=arn, ForceDeleteWithoutRecovery=True),
        "ResourceNotFoundException",
    ))

    second = sm.put_secret_value(SecretId=name, SecretString="generation-two")
    assert second["VersionId"] != first["VersionId"], "PutSecretValue reused the first VersionId"

    after_put = _entry(_batch_serving(sm, [name, steady], name, second["VersionId"]), name)
    assert (after_put["VersionId"], after_put.get("SecretString")) == (
        second["VersionId"], "generation-two",
    ), f"after the put the batch served {after_put.get('VersionId')!r} / {after_put.get('SecretString')!r}"

    sm.update_secret_version_stage(
        SecretId=name, VersionStage="AWSCURRENT",
        MoveToVersionId=first["VersionId"], RemoveFromVersionId=second["VersionId"],
    )

    batch = _batch_serving(sm, [name, steady], name, first["VersionId"])
    reverted = _entry(batch, name)
    assert (reverted["VersionId"], reverted.get("SecretString")) == (
        first["VersionId"], "generation-one",
    ), f"after the move the batch served {reverted.get('VersionId')!r} / {reverted.get('SecretString')!r}"
    assert reverted["VersionStages"] == ["AWSCURRENT"], (
        f"the reverted version carries stages {reverted['VersionStages']!r}"
    )
    untouched = _entry(batch, steady)
    assert (untouched["VersionId"], untouched.get("SecretString")) == (
        fixed["VersionId"], "unchanged",
    ), f"the other secret changed: {untouched.get('VersionId')!r} / {untouched.get('SecretString')!r}"
    assert batch["Errors"] == [], f"the batch reported errors {batch['Errors']!r}"

    previous = _previous_version(sm, name, second["VersionId"])
    assert (previous["VersionId"], previous["SecretString"]) == (
        second["VersionId"], "generation-two",
    ), f"AWSPREVIOUS points at {previous['VersionId']!r} holding {previous['SecretString']!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
