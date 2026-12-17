"""evaluator-read-returns-each-member-create-set."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "evaluator-read-returns-each-member-create-set"
GROUP = "representation"
SERVICES = ["bedrock-agentcore-control", "kms"]

_JUDGE_PROFILE = "amazon.nova-lite-v1:0"


def _judge_config() -> dict:
    """A session-level judge with a three-label categorical scale."""
    return {
        "llmAsAJudge": {
            "instructions": (
                "Decide whether the agent kept to the tools it was offered.\n\n"
                "Tools offered: {available_tools}\n\nSession: {context}"
            ),
            "ratingScale": {
                "categorical": [
                    {"label": "kept", "definition": "Every call used an offered tool."},
                    {"label": "partly", "definition": "Some calls used tools that were not offered."},
                    {"label": "ignored", "definition": "No call used an offered tool."},
                ]
            },
            "modelConfig": {"bedrockEvaluatorModelConfig": {"modelId": _JUDGE_PROFILE}},
        }
    }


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


def _retire_key(kms, key_id: str) -> None:
    """Schedule the key for deletion after the shortest waiting period."""
    try:
        kms.schedule_key_deletion(KeyId=key_id, PendingWindowInDays=7)
    except ClientError as exc:
        if exc.response.get("Error", {}).get("Code") == "KMSInvalidStateException":
            try:
                _key_state = kms.describe_key(KeyId=key_id)["KeyMetadata"]["KeyState"]
            except Exception:
                raise exc
            if _key_state not in ("PendingDeletion", "PendingReplicaDeletion"):
                raise
        if exc.response["Error"]["Code"] != "KMSInvalidStateException":
            raise


def _remove_evaluator(bac, evaluator_id: str) -> None:
    """Delete the evaluator and read until it is gone, so its key outlives it."""
    deadline = time.monotonic() + 180
    pause = 2.0
    sent = False
    while True:
        try:
            status = bac.get_evaluator(evaluatorId=evaluator_id)["status"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if not sent and status not in ("CREATING", "UPDATING", "DELETING"):
            bac.delete_evaluator(evaluatorId=evaluator_id)
            sent = True
        if time.monotonic() > deadline:
            raise AssertionError(f"evaluator still {status!r} 180 s into its teardown")
        time.sleep(pause)
        pause = min(pause * 1.5, 10.0)


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """GetEvaluator returns the name, description, level, judge configuration and customer key
    that CreateEvaluator set, member by member, once the evaluator is ACTIVE.
    """
    kms = ctx.client("kms")
    bac = ctx.client("bedrock-agentcore-control")

    key_arn = kms.create_key(
        Description="sim2real evaluator encryption key",
        KeyUsage="ENCRYPT_DECRYPT",
        KeySpec="SYMMETRIC_DEFAULT",
        Tags=[{"TagKey": "sim2real", "TagValue": CHECK}],
    )["KeyMetadata"]["Arn"]
    ctx.on_cleanup(lambda: _retire_key(kms, key_arn))

    name = ctx.unique_name("sim2real_evr_").replace("-", "_")
    description = "judges whether a session stayed within its offered tools"
    config = _judge_config()
    made = _once_model_ready(lambda: bac.create_evaluator(
        evaluatorName=name,
        description=description,
        evaluatorConfig=config,
        level="SESSION",
        kmsKeyArn=key_arn,
        tags={"sim2real": CHECK},
    ), _JUDGE_PROFILE)
    evaluator_id = made["evaluatorId"]
    ctx.on_cleanup(lambda: _remove_evaluator(bac, evaluator_id))

    deadline = time.monotonic() + 180
    while True:
        got = bac.get_evaluator(evaluatorId=evaluator_id)
        if got["status"] != "CREATING":
            break
        if time.monotonic() > deadline:
            raise AssertionError("evaluator still CREATING after 180 s")
        time.sleep(2)

    assert got["status"] == "ACTIVE", f"evaluator settled in {got['status']!r}, not ACTIVE"
    assert got["evaluatorId"] == evaluator_id, "GetEvaluator answered for a different evaluator id"
    assert got["evaluatorArn"] == made["evaluatorArn"], "GetEvaluator reports a different ARN than create"
    assert got["evaluatorName"] == name, f"evaluatorName read back as {got['evaluatorName']!r}, set {name!r}"
    assert got.get("description") == description, (
        f"description read back as {got.get('description')!r}, set {description!r}"
    )
    assert got["level"] == "SESSION", f"level read back as {got['level']!r}, set 'SESSION'"
    assert got.get("kmsKeyArn") == key_arn, "kmsKeyArn read back differs from the key the create named"
    assert got["evaluatorConfig"] == config, (
        f"evaluatorConfig read back as {got['evaluatorConfig']!r}, set {config!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
