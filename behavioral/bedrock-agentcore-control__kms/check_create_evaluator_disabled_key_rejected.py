"""create-evaluator-disabled-key-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-evaluator-disabled-key-rejected"
GROUP = "encryption"
SERVICES = ["bedrock-agentcore-control", "kms"]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


_JUDGE_MODEL = "global.amazon.nova-2-lite-v1:0"


def _config(text: str) -> dict:
    return {"llmAsAJudge": {
        "instructions": text,
        "ratingScale": {"categorical": [
            {"label": "Brief", "definition": "The reply is three sentences or fewer"},
            {"label": "Long", "definition": "The reply runs past three sentences"},
        ]},
        "modelConfig": {"bedrockEvaluatorModelConfig": {
            "modelId": _JUDGE_MODEL}},
    }}


def _gone(acc, evaluator_id: str, *, budget_s: float = 120.0) -> None:
    """Delete, then read until ResourceNotFoundException."""
    acc.delete_evaluator(evaluatorId=evaluator_id)
    deadline = time.monotonic() + budget_s
    while True:
        try:
            acc.get_evaluator(evaluatorId=evaluator_id, includedData="METADATA_ONLY")
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"evaluator still present {budget_s}s after delete")
        time.sleep(2)


def _listed_names(acc) -> set:
    found, token = set(), None
    while True:
        page = acc.list_evaluators(**({"nextToken": token} if token else {}))
        found.update(e["evaluatorName"] for e in page["evaluators"])
        token = page.get("nextToken")
        if not token:
            return found


def _await_key(kms, key_id: str, state: str, *, budget_s: float = 60.0) -> None:
    deadline = time.monotonic() + budget_s
    while True:
        seen = kms.describe_key(KeyId=key_id)["KeyMetadata"]["KeyState"]
        if seen == state:
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"key {seen} after {budget_s}s, expected {state}")
        time.sleep(2)


def _once_enabled(attempt, *, tries: int = 8, pause_s: float = 5.0) -> dict:
    """Retry ``attempt`` while the service still sees the re-enabled key as invalid."""
    for _ in range(tries - 1):
        try:
            return attempt()
        except ClientError as exc:
            err = exc.response["Error"]
            if (err["Code"], err.get("Message", "")) != (
                    "ValidationException", "The specified KMS key is in an invalid state"):
                raise
        time.sleep(pause_s)
    return attempt()


def _once_model_ready(attempt, model_id: str, *, budget_s: float = 180.0):
    """Run ``attempt``, retrying only while AgentCore refuses with its model-access message for
    ``model_id``: a freshly cleaned account's first evaluator meets it until Bedrock has enabled
    the model for the account. Any other outcome, or the same refusal past the budget, is final."""
    refusal = ("ValidationException", f"Role does not have access for model '{model_id}'")
    deadline = time.monotonic() + budget_s
    pause = 2.0
    while True:
        try:
            return attempt()
        except ClientError as exc:
            err = exc.response["Error"]
            if (err["Code"], err.get("Message", "")) != refusal or time.monotonic() > deadline:
                raise
        time.sleep(pause)
        pause = min(pause * 1.5, 10.0)


def _schedule_key_deletion_checked(kms, **kwargs) -> None:
    """ScheduleKeyDeletion; its invalid-state refusal counts as done only for a key DescribeKey
    reads as pending deletion, and any other state, or a failed read, raises the refusal."""
    try:
        kms.schedule_key_deletion(**kwargs)
    except ClientError as exc:
        if exc.response.get("Error", {}).get("Code") != "KMSInvalidStateException":
            raise
        try:
            state = kms.describe_key(KeyId=kwargs["KeyId"])["KeyMetadata"]["KeyState"]
        except Exception:
            raise exc
        if state not in ("PendingDeletion", "PendingReplicaDeletion"):
            raise


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateEvaluator naming a disabled customer managed key is refused and leaves no evaluator;
    the identical request succeeds once the key is enabled again.

    Reference: https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/evaluations-encryption.html
    """
    kms = ctx.client("kms")
    acc = ctx.client("bedrock-agentcore-control")
    evaluator_name = ctx.unique_name("dke_").replace("-", "_")[:48]
    rubric = "Decide whether the reply stays short.\n\nContext: {context}"

    created_key = kms.create_key(
        Description="key disabled before an evaluator names it",
        Tags=[{"TagKey": "check", "TagValue": CHECK}],
    )["KeyMetadata"]
    key_arn, key_id = created_key["Arn"], created_key["KeyId"]
    ctx.on_cleanup(_teardown(
        lambda: _schedule_key_deletion_checked(kms, KeyId=key_id, PendingWindowInDays=7),
        "NotFoundException",
    ))
    kms.disable_key(KeyId=key_id)
    _await_key(kms, key_id, "Disabled")

    def attempt():
        return acc.create_evaluator(
            evaluatorName=evaluator_name, level="TRACE", kmsKeyArn=key_arn,
            evaluatorConfig=_config(rubric), tags={"check": CHECK},
        )

    try:
        slipped = _once_model_ready(attempt, _JUDGE_MODEL)
    except ClientError as exc:
        got = (exc.response["Error"]["Code"], exc.response["Error"].get("Message", ""))
    else:
        slipped_id = slipped["evaluatorId"]
        ctx.on_cleanup(_teardown(lambda: _gone(acc, slipped_id), "ResourceNotFoundException"))
        raise AssertionError(
            f"CreateEvaluator with a disabled key was accepted: status {slipped['status']!r}"
        )
    assert got == ("ValidationException", "The specified KMS key is in an invalid state"), (
        f"CreateEvaluator with a disabled key was refused with {got!r}"
    )
    assert evaluator_name not in _listed_names(acc), (
        "the refused CreateEvaluator still lists an evaluator under its name"
    )

    kms.enable_key(KeyId=key_id)
    _await_key(kms, key_id, "Enabled")
    made = _once_enabled(lambda: _once_model_ready(attempt, _JUDGE_MODEL))
    evaluator_id = made["evaluatorId"]
    ctx.on_cleanup(_teardown(lambda: _gone(acc, evaluator_id), "ResourceNotFoundException"))

    deadline = time.monotonic() + 180
    while True:
        view = acc.get_evaluator(evaluatorId=evaluator_id, includedData="ALL_DATA")
        if view["status"] != "CREATING":
            break
        assert time.monotonic() < deadline, "evaluator still CREATING after 180s"
        time.sleep(2)
    assert view["status"] == "ACTIVE", f"evaluator under the enabled key ended {view['status']!r}"
    assert view.get("kmsKeyArn") == key_arn, f"evaluator reports kmsKeyArn {view.get('kmsKeyArn')!r}"
    assert view["evaluatorConfig"]["llmAsAJudge"]["instructions"] == rubric, (
        "instructions read back "
        f"{view['evaluatorConfig']['llmAsAJudge']['instructions']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
